// Username accounts get a fixed internal address so people can keep signing in with a name.
export const SYNTH_DOMAIN = "users.masdar.local";
export function synthEmail(username: string) {
  const b = new TextEncoder().encode(username.normalize("NFC").trim().toLowerCase());
  return "u" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("") + "@" + SYNTH_DOMAIN;
}
export const USERNAME = /^[\p{L}\p{N}._-]{2,40}$/u;
