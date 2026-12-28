import { get } from "node:http";

export async function lookup(req, path, origin, socketPath) {
  const cookie = req.headers.cookie
    ?.split(/;\s*/)
    .find((v) => v.startsWith("lab_session="));
  if (!cookie) return;
  return new Promise((resolve, reject) => {
    const call = get(
      {
        ...(socketPath ? { socketPath } : { hostname: "web", port: 8080 }),
        path: "/api/v1" + path,
        headers: {
          cookie,
          host: new URL(origin).host,
          ...(socketPath ? { "X-Lab-Public-Base-Path": "/" } : {}),
        },
        signal: AbortSignal.timeout(5000),
      },
      (response) => {
        if (response.statusCode !== 200) {
          response.resume();
          resolve();
          return;
        }
        let body = "";
        response.setEncoding("utf8");
        response.on("data", (part) => (body += part));
        response.on("error", reject);
        response.on("end", () => {
          try {
            resolve(JSON.parse(body));
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    call.on("error", reject);
  });
}
