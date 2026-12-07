"""
test_ec2_provisioner.py — Tests for EC2 guardrails, templates, and provisioning.
"""

import pytest
from app.schemas.ec2 import EC2CreateRequest
from app.guardrails.ec2_guardrails import validate_ec2_request
from app.guardrails.s3_guardrails import has_errors
from app.templates.ec2_template import build_merged_ec2_config
from app.provisioners.ec2_provisioner import create_ec2_instance


def test_ec2_defaults_pass():
    req = EC2CreateRequest(instance_name="cp-app-server")
    msgs = validate_ec2_request(req)
    assert not has_errors(msgs)


def test_ec2_open_ssh_blocked():
    req = EC2CreateRequest(
        instance_name="cp-app-server",
        ssh_allowed_cidrs=["0.0.0.0/0"],
    )
    msgs = validate_ec2_request(req)
    assert has_errors(msgs)
    assert any("entire internet" in m.message for m in msgs)


def test_ec2_unencrypted_ebs_blocked():
    req = EC2CreateRequest(
        instance_name="cp-app-server",
        encrypted_ebs=False,
    )
    msgs = validate_ec2_request(req)
    assert has_errors(msgs)
    assert any("encryption is not allowed" in m.message for m in msgs)


def test_ec2_disable_imdsv2_blocked():
    req = EC2CreateRequest(
        instance_name="cp-app-server",
        imdsv2_required=False,
    )
    msgs = validate_ec2_request(req)
    assert has_errors(msgs)
    assert any("IMDSv2" in m.message for m in msgs)


def test_ec2_provisioning_success():
    req = EC2CreateRequest(
        instance_name="cp-unit-test-node",
        ssh_allowed_cidrs=["10.100.0.0/24"],
    )
    config = build_merged_ec2_config(req)
    result = create_ec2_instance(config)

    assert result["instance_id"].startswith("i-")
    assert result["instance_name"] == "cp-unit-test-node"
    assert result["security_group_id"].startswith("sg-")


def test_instance_connect_requires_public_ipv4():
    request = EC2CreateRequest(instance_connect=True, assign_public_ip=False)
    assert any(
        message.field == "instance_connect" and message.level == "error"
        for message in validate_ec2_request(request)
    )


def test_instance_connect_adds_only_aws_managed_ipv4_prefix():
    from unittest.mock import Mock

    from app.provisioners.ec2_provisioner import allow_instance_connect

    ec2 = Mock()
    name = "com.amazonaws.us-east-1.ec2-instance-connect"
    ec2.get_paginator.return_value.paginate.return_value = [{"PrefixLists": [
        {"OwnerId": "123456789012", "PrefixListName": name, "AddressFamily": "IPv4", "PrefixListId": "pl-custom"},
        {"OwnerId": "AWS", "PrefixListName": name, "AddressFamily": "IPv4", "PrefixListId": "pl-aws"},
    ]}]
    allow_instance_connect(ec2, "sg-instance", "us-east-1")
    ec2.authorize_security_group_ingress.assert_called_once_with(
        GroupId="sg-instance",
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "PrefixListIds": [{"PrefixListId": "pl-aws", "Description": "EC2 Instance Connect browser SSH"}],
        }],
    )


def test_inventory_instance_connect_requires_a_dedicated_group(client, monkeypatch):
    from unittest.mock import Mock

    from app.routers import ec2 as router

    created = client.post("/api/ec2/create", json={"instance_name": "cp-browser-ssh"})
    assert created.status_code == 201
    resource = created.json()
    instance_id = resource["instance_id"]
    ec2 = Mock()
    ec2.describe_instances.return_value = {"Reservations": [{"Instances": [{
        "InstanceId": instance_id,
        "State": {"Name": "running"},
        "PublicIpAddress": "192.0.2.10",
        "SecurityGroups": [{"GroupName": "cp-browser-ssh-sg", "GroupId": "sg-dedicated"}],
    }]}]}
    interfaces = ec2.get_paginator.return_value.paginate
    interfaces.return_value = [{"NetworkInterfaces": [
        {"Attachment": {"InstanceId": instance_id}},
        {"Attachment": {"InstanceId": "i-other"}},
    ]}]
    monkeypatch.setattr(router, "get_aws_client", lambda *args, **kwargs: ec2)
    authorize = Mock()
    monkeypatch.setattr(router, "allow_instance_connect", authorize)
    endpoint = f"/api/ec2/{resource['id']}/instance-connect"

    assert client.post(endpoint).status_code == 409
    authorize.assert_not_called()

    interfaces.return_value = [{"NetworkInterfaces": [{"Attachment": {"InstanceId": instance_id}}]}]
    assert client.post(endpoint).status_code == 200
    authorize.assert_called_once_with(ec2, "sg-dedicated", "us-east-1")
    assert client.get("/api/ec2/").json()[0]["config"]["instance_connect"] is True
