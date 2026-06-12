# ApiAuth (JavaScript)

Conversão do gem Ruby [api-auth](https://github.com/mgomes/api_auth) para Node.js.

ApiAuth implementa autenticação HMAC-SHA (compatível com AWS) para comunicação entre aplicações HTTP. Assina requisições no cliente e valida assinaturas no servidor usando apenas headers HTTP.

## Requisitos

- Node.js >= 18

## Instalação

```sh
cd /home/TARCISO.SCARIOT/projetos/api_auth_js
npm install
```

## Uso

### Cliente (objeto simples)

```js
import { ApiAuth } from 'api-auth';

const accessId = '1044';
const secretKey = ApiAuth.generateSecretKey();

const request = {
  method: 'POST',
  url: '/resource',
  headers: { 'Content-Type': 'application/json' },
  body: '{"key": "value"}',
};

ApiAuth.sign(request, accessId, secretKey, { digest: 'sha256' });
// request.headers.Authorization, Date e X-Authorization-Content-SHA256 estão definidos
```

### Cliente (Fetch API)

```js
const request = new Request('https://api.example.com/resource', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: '{"key": "value"}',
});

await ApiAuth.signAsync(request, accessId, secretKey);
const response = await fetch(request);
```

### Cliente (Axios)

```js
import axios from 'axios';
import { createAxiosAuthInterceptor } from 'api-auth/axios';

const client = axios.create({ baseURL: 'https://api.example.com' });
client.interceptors.request.use(createAxiosAuthInterceptor(accessId, secretKey));
```

### Servidor (Express)

```js
import express from 'express';
import { ApiAuth } from 'api-auth';
import { apiAuthMiddleware } from 'api-auth/express';

const app = express();
app.use(express.json({ verify: (req, res, buf) => { req.rawBody = buf.toString(); } }));

app.use(apiAuthMiddleware(async (req, accessId) => {
  return Account.findByAccessId(accessId);
}));

app.get('/protected', (req, res) => {
  res.json({ message: 'Authenticated!' });
});
```

### Servidor (validação manual)

```js
import { ApiAuth } from 'api-auth';

const accessId = ApiAuth.accessId(request);
const account = await Account.findByAccessId(accessId);

if (!account || !await ApiAuth.authenticAsync(request, account.secretKey)) {
  return res.status(401).send('Unauthorized');
}
```

## API

| Método Ruby | Método JavaScript |
|-------------|-------------------|
| `ApiAuth.sign!` | `ApiAuth.sign` / `ApiAuth.signAsync` |
| `ApiAuth.authentic?` | `ApiAuth.authentic` / `ApiAuth.authenticAsync` |
| `ApiAuth.access_id` | `ApiAuth.accessId` |
| `ApiAuth.generate_secret_key` | `ApiAuth.generateSecretKey` |

Opções usam camelCase: `digest`, `clockSkew`, `overrideHttpMethod`, `headersToSign`.

## Testes

```sh
npm test
```

## Copyright

Copyright (c) 2014 Mauricio Gomes. Ver LICENSE.txt.
