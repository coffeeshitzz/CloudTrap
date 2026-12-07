"""
test_lifecycle.py — duplicate-name conflicts and real delete behaviour (moto).
"""


def test_duplicate_s3_bucket_is_rejected_with_409(client, aws_mock):
    body = {"bucket_name": "cp-dup-bucket"}
    assert client.post("/api/s3/create", json=body).status_code == 201
    second = client.post("/api/s3/create", json=body)
    assert second.status_code == 409
    assert "already" in second.json()["detail"].lower()


def test_duplicate_iam_role_is_rejected_with_409(client, aws_mock):
    body = {"role_name": "cp-dup-role"}
    assert client.post("/api/iam/create", json=body).status_code == 201
    second = client.post("/api/iam/create", json=body)
    assert second.status_code == 409


def test_s3_delete_removes_bucket_from_aws(client, aws_mock):
    import boto3

    created = client.post("/api/s3/create", json={"bucket_name": "cp-del-bucket"}).json()
    assert client.delete(f"/api/s3/{created['id']}").status_code == 200
    names = [b["Name"] for b in boto3.client("s3", region_name="us-east-1").list_buckets()["Buckets"]]
    assert "cp-del-bucket" not in names
    assert "cp-del-bucket-access-logs" not in names


def test_iam_delete_removes_role_from_aws(client, aws_mock):
    import boto3

    created = client.post("/api/iam/create", json={"role_name": "cp-del-role"}).json()
    assert client.delete(f"/api/iam/{created['id']}").status_code == 200
    roles = [r["RoleName"] for r in boto3.client("iam", region_name="us-east-1").list_roles()["Roles"]]
    assert "cp-del-role" not in roles


def test_ec2_create_and_delete(client, aws_mock):
    created = client.post("/api/ec2/create", json={"instance_name": "cp-del-node"})
    assert created.status_code == 201
    listing = client.get("/api/ec2/").json()
    assert listing[0]["aws_arn"]
    assert client.delete(f"/api/ec2/{created.json()['id']}").status_code == 200
    assert client.get("/api/ec2/").json() == []
