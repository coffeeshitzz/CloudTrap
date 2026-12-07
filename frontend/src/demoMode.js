// True when the app is built as the browser-only demo (VITE_DEMO=true): no backend, everything simulated locally.
export const DEMO = import.meta.env.VITE_DEMO === 'true';
