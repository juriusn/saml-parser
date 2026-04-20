import { DOMParser } from '@xmldom/xmldom';
import xpathLib from 'xpath';

const NS = { samlp:'urn:oasis:names:tc:SAML:2.0:protocol', saml:'urn:oasis:names:tc:SAML:2.0:assertion' };
const sel = xpathLib.useNamespaces(NS);

export class SAMLError extends Error {
  constructor(m, code, ctx={}) { super(m); this.name='SAMLError'; this.code=code; this.context=ctx; }
}

function parseXML(xml) {
  return new DOMParser({ onError:(lv,msg)=>{ if(lv==='error'||lv==='fatalError') throw new SAMLError(String(msg),'PARSE_FAILED'); } })
    .parseFromString(xml,'application/xml');
}

const one  = (d,xp,c) => { const n=sel(xp,c||d); return Array.isArray(n)?(n[0]||null):(n||null); };
const all  = (d,xp,c) => { const n=sel(xp,c||d); return Array.isArray(n)?n:(n?[n]:[]); };
const text = (d,xp,c) => { const n=one(d,xp,c); return n?(n.textContent||'').trim():null; };

export function parseSAML(xml, opts={}) {
  const { audience, skewMs=30000 } = opts;
  const doc  = parseXML(xml);
  const cond = one(doc,'//saml:Conditions');
  if (cond) {
    const now=Date.now(), nb=cond.getAttribute('NotBefore'), na=cond.getAttribute('NotOnOrAfter');
    if (nb && now < new Date(nb).getTime()-skewMs) throw new SAMLError('Not yet valid','NOT_YET_VALID',{notBefore:nb});
    if (na && now >= new Date(na).getTime()+skewMs) throw new SAMLError('Expired','EXPIRED',{notOnOrAfter:na});
    if (audience) {
      const auds = all(doc,'//saml:AudienceRestriction/saml:Audience').map(n=>n.textContent.trim());
      const found = auds.some(a => a===audience);
      if (auds.length && found===false) throw new SAMLError('Audience mismatch','AUDIENCE_MISMATCH',{expected:audience,found:auds});
    }
  }
  const nid=one(doc,'//saml:Subject/saml:NameID'), as_=one(doc,'//saml:AuthnStatement'), cn=one(doc,'//saml:Conditions');
  const attributes={};
  for (const a of all(doc,'//saml:AttributeStatement/saml:Attribute')) {
    const name=a.getAttribute('Name')||a.getAttribute('FriendlyName'); if (!name) continue;
    attributes[name]=all(doc,'saml:AttributeValue',a).map(n=>n.textContent.trim()).filter(Boolean);
  }
  return { nameID:nid?nid.textContent.trim():null, nameIDFormat:nid?(nid.getAttribute('Format')||''):'',
    sessionIndex:as_?(as_.getAttribute('SessionIndex')||null):null,
    authnContext:text(doc,'//saml:AuthnStatement/saml:AuthnContext/saml:AuthnContextClassRef'),
    issuer:text(doc,'//saml:Issuer'),
    notBefore:cn?(cn.getAttribute('NotBefore')||null):null,
    notOnOrAfter:cn?(cn.getAttribute('NotOnOrAfter')||null):null,
    audiences:all(doc,'//saml:AudienceRestriction/saml:Audience').map(n=>n.textContent.trim()),
    attributes };
}

export function parseSAMLResponse(b64, opts={}) {
  let xml; try { xml=Buffer.from(b64.replace(/\s/g,''),'base64').toString('utf8'); }
  catch(e) { throw new SAMLError('Bad base64','DECODE_FAILED'); }
  return parseSAML(xml,opts);
}

export const AZURE_FIELD_MAP = {
  email:           'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
  firstName:       'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
  lastName:        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
  displayName:     'http://schemas.microsoft.com/identity/claims/displayname',
  roles:           'http://schemas.microsoft.com/ws/2008/06/identity/claims/role',
  tenantId:        'http://schemas.microsoft.com/identity/claims/tenantid',
  objectId:        'http://schemas.microsoft.com/identity/claims/objectidentifier',
  identityProvider:'http://schemas.microsoft.com/identity/claims/identityprovider',
  authnMethods:    'http://schemas.microsoft.com/claims/authnmethodsreferences',
};

export const OKTA_FIELD_MAP = { email:'email', firstName:'firstName', lastName:'lastName', displayName:'displayName', roles:'groups' };

export function toUser(assertion, fieldMap=AZURE_FIELD_MAP) {
  const a=assertion.attributes, get=k=>(a[fieldMap[k]]||[])[0]||null, getAll=k=>a[fieldMap[k]]||[];
  const fn=get('firstName'), ln=get('lastName'), methods=a[fieldMap.authnMethods]||[];
  return { id:assertion.nameID, email:get('email'), firstName:fn, lastName:ln,
    displayName:get('displayName')||[fn,ln].filter(Boolean).join(' ')||assertion.nameID,
    roles:getAll('roles'), tenantId:get('tenantId')||null, objectId:get('objectId')||null,
    identityProvider:get('identityProvider')||null,
    mfaUsed:methods.some(m=>m.indexOf('multipleauthn')!==-1),
    sessionIndex:assertion.sessionIndex, authnContext:assertion.authnContext };
}
