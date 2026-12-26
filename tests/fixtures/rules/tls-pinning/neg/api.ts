export function callApi(url: string) {
  return fetch(url, { method: 'GET' });
}
