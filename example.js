import { parseSAML, toUser, SAMLError } from './index.js';

const XML = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
  <Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sts.windows.net/ead2f326-a1b4-4cb5-9b1a-c93045270a3c/</Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="_787eda40" IssueInstant="2026-04-15T15:57:15Z" Version="2.0">
    <Issuer>https://sts.windows.net/ead2f326-a1b4-4cb5-9b1a-c93045270a3c/</Issuer>
    <Subject><NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">junnie.chung@nycfirepension.org</NameID></Subject>
    <Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2099-12-31T00:00:00Z">
      <AudienceRestriction><Audience>https://fpf-tst-firepensionportal.fdnypen.local/</Audience></AudienceRestriction>
    </Conditions>
    <AttributeStatement>
      <Attribute Name="http://schemas.microsoft.com/identity/claims/tenantid"><AttributeValue>ead2f326-a1b4-4cb5-9b1a-c93045270a3c</AttributeValue></Attribute>
      <Attribute Name="http://schemas.microsoft.com/identity/claims/objectidentifier"><AttributeValue>c384e28f-7829-4572-83a8-a113b1d26c9d</AttributeValue></Attribute>
      <Attribute Name="http://schemas.microsoft.com/identity/claims/displayname"><AttributeValue>Junnie Chung</AttributeValue></Attribute>
      <Attribute Name="http://schemas.microsoft.com/identity/claims/identityprovider"><AttributeValue>https://sts.windows.net/ead2f326/</AttributeValue></Attribute>
      <Attribute Name="http://schemas.microsoft.com/claims/authnmethodsreferences">
        <AttributeValue>http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password</AttributeValue>
        <AttributeValue>http://schemas.microsoft.com/claims/multipleauthn</AttributeValue>
      </Attribute>
      <Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"><AttributeValue>Junnie</AttributeValue></Attribute>
      <Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"><AttributeValue>Chung</AttributeValue></Attribute>
      <Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><AttributeValue>junnie.chung@nycfirepension.org</AttributeValue></Attribute>
    </AttributeStatement>
    <AuthnStatement AuthnInstant="2026-04-15T15:57:04Z" SessionIndex="_787eda40-7bd3-4747-a285-b6ef0c6d2e00">
      <AuthnContext><AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</AuthnContextClassRef></AuthnContext>
    </AuthnStatement>
  </Assertion>
</samlp:Response>`;

const hr = () => console.log('-'.repeat(52));

// CASE 1 — ACS callback: parse response, build session
hr(); console.log('CASE 1: ACS callback — parse + session'); hr();
try {
  const assertion = parseSAML(XML, { audience: 'https://fpf-tst-firepensionportal.fdnypen.local/' });
  const user = toUser(assertion);
  console.log(JSON.stringify({
    id:          user.id,
    displayName: user.displayName,
    email:       user.email,
    firstName:   user.firstName,
    lastName:    user.lastName,
    tenantId:    user.tenantId,
    objectId:    user.objectId,
    mfaUsed:     user.mfaUsed,
    expires:     assertion.notOnOrAfter,
  }, null, 2));
} catch (e) {
  if (e instanceof SAMLError) console.error(e.code + ': ' + e.message);
  else throw e;
}

// CASE 2 — MFA gate
hr(); console.log('CASE 2: MFA gate'); hr();
const u2 = toUser(parseSAML(XML));
console.log(u2.mfaUsed
  ? 'ALLOWED — MFA confirmed for ' + u2.displayName
  : 'BLOCKED — step-up auth required');

// CASE 3 — RBAC check
hr(); console.log('CASE 3: RBAC — require PensionAdmin role'); hr();
const u3 = toUser(parseSAML(XML));
console.log('Roles in token:', u3.roles.length ? u3.roles : ['(none — add groups in Azure AD app manifest)']);
console.log(u3.roles.includes('PensionAdmin') ? 'ALLOWED' : 'DENIED — lacks PensionAdmin role');

// CASE 4 — Audit log
hr(); console.log('CASE 4: Audit log entry'); hr();
const a4 = parseSAML(XML);
const u4 = toUser(a4);
console.log(JSON.stringify({
  event:        'saml_login',
  timestamp:    new Date().toISOString(),
  nameID:       a4.nameID,
  objectId:     u4.objectId,
  tenantId:     u4.tenantId,
  mfaUsed:      u4.mfaUsed,
  issuer:       a4.issuer,
  sessionIndex: a4.sessionIndex,
}, null, 2));

// CASE 5 — Wrong audience (error demo)
hr(); console.log('CASE 5: Audience mismatch error'); hr();
try {
  parseSAML(XML, { audience: 'https://wrong.example.com/' });
} catch (e) {
  console.log('SAMLError code:', e.code);
  console.log('expected:      ', e.context.expected);
  console.log('found:         ', e.context.found);
}
