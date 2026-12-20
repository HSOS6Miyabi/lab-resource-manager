// Do not reserve on token-sub lookup or SAML, only on a portal-authenticated login lookup.
export function providerAccountLookup(db, issuer, clients) {
  return async (client, { id, sub }) => {
    const registration = clients.find((c) => c.client_id === client);
    if (!registration) return;
    if (id != null && sub == null && registration.protocol === "oidc") {
      await db.query("select public.reserve_provider_portal_subject($1,$2,$3,$4)",
        [registration.resource_id, issuer, client, id]);
    }
    const result = await db.query(
      `select user_id,subject,username,real_name,email,email_verified,uid_number,picture
       from provider_accounts where resource_id=$1 and issuer=$2 and client_id=$3
       and (user_id=$4 or subject=$5)`,
      [registration.resource_id, issuer, client, id, sub],
    );
    if (result.rowCount === 1) return result.rows[0];
  };
}
