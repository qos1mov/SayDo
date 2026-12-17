import { json, queryParam, type Req, type Res } from '../lib/http.js';
import {
  handleAuthorizationServerMetadata,
  handleAuthorizeApprove,
  handleAuthorizeGet,
  handleProtectedResourceMetadata,
  handleRegister,
  handleRevoke,
  handleToken,
} from '../lib/oauth.js';

export default async function handler(req: Req, res: Res): Promise<void> {
  const action = queryParam(req, 'action') || '';
  switch (action) {
    case 'protected-resource':
      return handleProtectedResourceMetadata(req, res);
    case 'authorization-server':
      return handleAuthorizationServerMetadata(req, res);
    case 'register':
      return handleRegister(req, res);
    case 'authorize':
      return handleAuthorizeGet(req, res);
    case 'authorize-approve':
      return handleAuthorizeApprove(req, res);
    case 'token':
      return handleToken(req, res);
    case 'revoke':
      return handleRevoke(req, res);
    default:
      return json(res, 404, { error: 'not_found' });
  }
}
