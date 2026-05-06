/**
 * Backend base URL. macOS often reserves port 5000 (AirPlay); default is 5001.
 * Override: VITE_API_URL=http://localhost:5000 npm run dev
 */
const normalizeBase = (base) => base.replace(/\/$/, '');

export const getApiBase = () =>
  normalizeBase(import.meta.env.VITE_API_URL ?? 'http://localhost:5001');

export const apiUrl = (path) => {
  const p = path.startsWith('/') ? path : `/${path}`;
  return `${getApiBase()}${p}`;
};

export const fetchApi = async (path, options = {}) => {
  const res = await fetch(apiUrl(path), {
    ...options,
    headers: {
      Accept: 'application/json',
      ...options.headers,
    },
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(text || `${res.status} ${res.statusText}`);
  }
  return res.json();
};
