import { fetch } from 'react-native-ssl-pinning';

export function callApi(url: string) {
  return fetch(url, { sslPinning: { certs: ['api_cert'] } });
}
