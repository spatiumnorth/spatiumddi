// Mirrors the git driver's ``_url_kind`` (backend services/backup/targets/
// git_repo.py): "https" for https://, "ssh" for ssh:// or user@host:path,
// "" for anything the API refuses (http://, file://, a leading "-", a
// control character or space). Keep the two in step (#5830).
export function urlKindOf(url: string): string {
  const u = url.trim();
  // eslint-disable-next-line no-control-regex
  if (u.startsWith("-") || /[\u0000-\u0020]/.test(u)) return "";
  if (/^https:\/\//i.test(u)) return "https";
  if (
    /^ssh:\/\//i.test(u) ||
    /^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:(?!\/\/)\S+$/.test(u)
  )
    return "ssh";
  return "";
}
