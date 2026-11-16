// NEGATIVE-CONTROL FIXTURE. A function config the config check must reject:
// no rate limit, every HTTP method, default path.

export const config = {
  path: "/open/:anything",
};
