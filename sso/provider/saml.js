import saml from "samlify";
import * as validator from "@authenio/samlify-node-xmllint";
import { randomUUID } from "node:crypto";
saml.setSchemaValidator(validator);
export const escape = (v) =>
  String(v).replace(
    /[&<>"']/g,
    (c) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&apos;",
      })[c],
  );
const binding = (type) => "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-" + type;
const format = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
export function federation(issuer, privateKey, signingCert, clients) {
  const url = issuer + "/protocol/saml";
  const idp = saml.IdentityProvider({
    entityID: issuer,
    privateKey,
    signingCert,
    nameIDFormat: [format],
    requestSignatureAlgorithm:
      "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    singleSignOnService: ["Redirect", "POST"].map((type) => ({
      Binding: binding(type),
      Location: url,
    })),
  });
  const providers = clients.map((client) => ({
    client,
    sp: saml.ServiceProvider({
      entityID: client.client_id,
      wantAssertionsSigned: true,
      wantMessageSigned: true,
      assertionConsumerService: [
        { Binding: binding("POST"), Location: client.callback_url },
      ],
    }),
  }));
  async function parse(req) {
    for (const { client, sp } of providers) {
      let info;
      try {
        info = await idp.parseLoginRequest(
          sp,
          req.method === "GET" ? "redirect" : "post",
          req,
        );
      } catch {
        continue;
      }
      const { issuer: entity, request: r } = info.extract;
      if (entity !== client.client_id) continue;
      if (
        r.destination !== url ||
        !r.id ||
        !r.issueInstant ||
        !(Math.abs(Date.now() - Date.parse(r.issueInstant)) < 300000) ||
        (r.assertionConsumerServiceUrl &&
          r.assertionConsumerServiceUrl !== client.callback_url)
      )
        break;
      return { client, sp, info };
    }
    throw Error("Invalid SAML request");
  }
  async function sign({ client, sp, info }, account) {
    const now = new Date().toISOString();
    const until = new Date(Date.now() + 180000).toISOString();
    const attrs = {
      mail: account.email,
      givenName: account.username,
      sn: account.uid_number,
      ...(account.picture ? {picture:account.picture} : {}),
    };
    const id = "_" + randomUUID();
    const tags = {
      StatusCode: "urn:oasis:names:tc:SAML:2.0:status:Success",
      ID: id,
      AssertionID: "_" + randomUUID(),
      IssueInstant: now,
      Destination: client.callback_url,
      InResponseTo: info.extract.request.id,
      Issuer: issuer,
      NameIDFormat: format,
      NameID: account.username,
      SubjectRecipient: client.callback_url,
      Audience: client.client_id,
      ConditionsNotBefore: new Date(Date.now() - 30000).toISOString(),
      ConditionsNotOnOrAfter: until,
      SubjectConfirmationDataNotOnOrAfter: until,
      AuthnStatement:
        '<saml:AuthnStatement AuthnInstant="' +
        now +
        '" SessionIndex="' +
        id +
        '"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>',
      AttributeStatement:
        "<saml:AttributeStatement>" +
        Object.entries(attrs)
          .map(
            ([k, v]) =>
              '<saml:Attribute Name="' +
              k +
              '"><saml:AttributeValue xsi:type="xs:string">' +
              escape(v ?? "") +
              "</saml:AttributeValue></saml:Attribute>",
          )
          .join("") +
        "</saml:AttributeStatement>",
    };
    return idp.createLoginResponse(
      sp,
      info,
      "post",
      {},
      {
        customTagReplacement: (template) => ({
          id,
          context: template.replace(/\{(\w+)\}/g, (_, k) =>
            k.endsWith("Statement") ? tags[k] : escape(tags[k]),
          ),
        }),
      },
    );
  }
  return { parse, sign, metadata: idp.getMetadata(), providers };
}
