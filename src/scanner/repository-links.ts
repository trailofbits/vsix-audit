export interface GitHubRepository {
  owner: string;
  name: string;
  url: string;
}

function githubUrl(value: string): URL {
  const normalized = value
    .replace(/^github:/i, "https://github.com/")
    .replace(/^git@github\.com:/i, "https://github.com/")
    .replace(/^git\+/i, "");
  return new URL(normalized.includes("://") ? normalized : `https://github.com/${normalized}`);
}

function supportedGithubUrl(url: URL): boolean {
  if (url.hostname !== "github.com" && url.hostname !== "www.github.com") return false;
  if (url.password !== "") return false;
  if (url.protocol === "ssh:") return url.username === "git" && ["", "22"].includes(url.port);
  if (url.port !== "") return false;
  return ["https:", "http:", "git:"].includes(url.protocol) && url.username === "";
}

function hasUnsafeCharacters(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 32 || code === 127) return true;
  }
  return /\s/u.test(value);
}

/** Normalize GitHub web, npm shorthand, and Git SSH links without fetching the declared URL. */
export function parseGitHubRepository(value: string): GitHubRepository | null {
  const trimmed = value.trim();
  if (trimmed.length > 2048 || hasUnsafeCharacters(trimmed)) return null;
  try {
    const url = githubUrl(trimmed);
    if (!supportedGithubUrl(url)) return null;
    return repositoryPath(url.pathname);
  } catch {
    return null;
  }
}

function repositoryPath(path: string): GitHubRepository | null {
  const [, ownerPart, namePart] = path.split("/");
  if (ownerPart === undefined || namePart === undefined) return null;
  const owner = decodeURIComponent(ownerPart).toLowerCase();
  const name = decodeURIComponent(namePart)
    .replace(/\.git$/i, "")
    .toLowerCase();
  return parseCanonicalGitHubUrl(`https://github.com/${owner}/${name}`);
}

/** Revalidate saved URLs before a lookup without stripping a second .git suffix. */
export function parseCanonicalGitHubUrl(url: string): GitHubRepository | null {
  const match = /^https:\/\/github\.com\/([a-z\d][a-z\d-]{0,38})\/([a-z\d_.-]{1,100})$/.exec(url);
  const owner = match?.[1];
  const name = match?.[2];
  if (owner === undefined || name === undefined || name === "." || name === "..") return null;
  return { owner, name, url };
}
