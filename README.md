# saml-parser

Self-Learning Guide
A minimal SAML 2.0 parser library for Node.js

---
Covers every file, every function, every design decision — with annotated source and worked examples drawn from a real Azure AD SAMLResponse.

What this library does:

saml-parser is a focused Node.js module that does one thing: takes a SAML 2.0 Response — either as a raw XML string or as the base64-encoded POST param Azure AD / Okta send to your app — and returns a clean JavaScript object you can store in a session.

It has no framework opinions. 
Drop it into any Node environment and call two functions.

What you give it : What you get back
base64 SAMLResponse string (from POST body) : parseSAMLResponse() -> SAMLAssertion object

raw XML string (already decoded) : 
parseSAML() -> SAMLAssertion object

SAMLAssertion + optional field map : 
toUser() -> clean AppUser object

---

File map :

saml-parser/
├── index.js          The complete library — all exports live here

├── example.js        5 runnable use cases against a real Azure AD response

├── package.json      Module declaration and two dependency declarations

└── node_modules/     Installed by npm install (never edit manually)

    ├── @xmldom/       DOM parser for Node (replaces browser's DOMParser)
    
    └── xpath/         XPath engine for Node (replaces browser's document.evaluate)


---

 package.json — explained line by line :

{
  "name": "saml-parser",       // module identifier
  
  "version": "1.0.0",
  
  "type": "module",             // <-- critical: tells Node to treat .js files
  
                                //     as ES Modules (import/export syntax)
                                
  "main": "index.js",           // entry point when another file imports this package
  
  "dependencies": {
  
    "@xmldom/xmldom": "^0.9.3", // DOM parser for Node — provides DOMParser class
    
    "xpath": "^0.0.34"          // XPath engine — provides namespace-aware queries
    
  }
  
}

---

The two dependencies:

@xmldom/xmldom : DOMParser class that works in Node
Browsers have DOMParser built in; Node does not. This package is a spec-compliant implementation of the W3C DOM API.

xpath :
xpath.useNamespaces() — namespace-aware XPath
Browsers have document.evaluate() built in; Node does not. This package provides the same capability with a simpler array-returning API.


NOTE  Both packages together are ~200KB. There are no transitive dependencies — npm install adds exactly these two packages and nothing else.


---

index.js — complete walkthrough :

- Imports and namespace setup

  The two imports bring in the Node-side XML stack. NS is a plain object that maps short prefix names (saml, samlp) to their full namespace URI strings. This is necessary because the SAML XML uses qualified element names like saml:NameID and samlp:Response — without the mapping, XPath queries would find nothing.

   xpathLib.useNamespaces(NS) returns a pre-configured selector function stored in sel. Every XPath query in the library goes through sel — it is called three times via the one, all, and text helpers below.

The DS namespace (XML Digital Signature) is not included because this library does not verify signatures. If you add signature verification later, add ds: 'http://www.w3.org/2000/09/xmldsig#' to NS.  

- SAMLError class 
  
  Extending the built-in Error class means: (1) you get a stack trace automatically, (2) instanceof SAMLError works in catch blocks, (3) any generic catch(err) handler that expects an Error object still works. The added .code and .context fields let callers respond programmatically without parsing the message string.


- parseXML (internal)
 
    This is a private function — not exported — so callers cannot use it directly. It wraps @xmldom/xmldom's DOMParser. The onError callback is the API change from xmldom 0.8 to 0.9: older versions used an errorHandler object; 0.9+ uses this callback. The callback converts XML parse errors into SAMLError throws rather than silent failures.

    parseFromString returns a Document object identical in shape to what browsers return from new DOMParser().parseFromString(). From this point on, all code uses the same DOM API that would work in a browser.

- XPath helper trio (internal)

  These three one-liners are the entire query interface for the rest of the library. Parameters: d = document, xp = XPath string, c = optional context node (defaults to the document root).

  The context node (c) is the critical parameter for extracting attribute values. When iterating saml:Attribute elements, you pass the current Attribute element as c so that 'saml:AttributeValue' is scoped to children of that element rather than all AttributeValue elements in the entire document.


// Without context — WRONG: returns ALL AttributeValues from every Attribute
all(doc, '//saml:AttributeValue')
 
// With context — CORRECT: returns only the values for this one Attribute
all(doc, 'saml:AttributeValue', attributeNode)


- parseSAML(xml, opts) — the core function


- parseSAMLResponse(base64, opts)

  A thin wrapper around parseSAML. The two steps before calling parseSAML are:
b64.replace(/\\s/g,'') — strip whitespace. Base64 strings sent over HTTP sometimes contain line breaks or spaces that cause Buffer.from to throw.
Buffer.from(..., 'base64').toString('utf8') — Node's built-in base64 decoder. Produces the raw XML string.
  
  
- Field maps — AZURE_FIELD_MAP and OKTA_FIELD_MAP
  
The attributes object returned by parseSAML is keyed by the raw SAML attribute Name. Azure AD uses long XML Schema URIs; Okta uses short friendly strings. A field map is just a plain object that tells toUser() which URI to look up for each logical field.  

---

example.js — use cases explained

example.js contains five self-contained cases that exercise the library against the real Azure AD SAMLResponse issued to junnie.chung@nycfirepension.org. Each case is independent — you can copy any one into your own project.

- Case 1 — ACS callback (the primary use case)

  This is what runs in your POST /saml/callback route. The audience string must exactly match the saml:Audience value the IdP puts in the token. In Azure AD this is the Application ID URI you configured in the Enterprise Application.

- Case 2 — MFA gate

  Azure AD sends two values in authnmethodsreferences when MFA was used: one for the password method and one for 'multipleauthn'. toUser() detects the second value and sets mfaUsed:true. Use this to protect sensitive routes that require MFA even when the session is already established.

- Case 3 — RBAC check
 
    roles comes from the 'http://schemas.microsoft.com/ws/2008/06/identity/claims/role' claim. In the test token this array is empty because Azure AD only sends role claims when you assign App Roles in the Enterprise Application manifest and assign the user to a role. To populate it: open Azure Portal -> Enterprise Applications -> your app -> App roles, create a 'PensionAdmin' role, then assign Junnie Chung to it.

- Case 4 — Audit log
   
  The objectId is the correct identifier for audit logs — unlike the email address it never changes even if the user renames their account. sessionIndex is what you send to the IdP in a SAML Single Logout request to invalidate the specific IdP session.

- Case 5 — Audience mismatch error handling

  Always wrap parseSAML calls in try/catch. The e.context object gives you exactly what was expected vs. what the token contained — log both when this error occurs, as it often reveals a misconfigured SP entityID or a response intended for a different application.
