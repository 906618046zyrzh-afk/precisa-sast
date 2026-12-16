"""Zero-dependency GitLab / Git repository checkout helper for CLI & n8n Execute Command workflows."""
import hashlib
import os
import shutil
import subprocess
import tempfile
import urllib.parse


def _inject_token(git_url, token):
    if not token:
        return git_url
    parsed = urllib.parse.urlsplit(git_url)
    if parsed.scheme not in ("http", "https"):
        return git_url
    if "@" in parsed.netloc:
        return git_url
    enc_tok = urllib.parse.quote(str(token), safe="")
    authed_netloc = "oauth2:%s@%s" % (enc_tok, parsed.netloc)
    return urllib.parse.urlunsplit((parsed.scheme, authed_netloc, parsed.path, parsed.query, parsed.fragment))


def _sanitize_url(git_url):
    parsed = urllib.parse.urlsplit(git_url)
    if "@" in parsed.netloc:
        host = parsed.netloc.rsplit("@", 1)[1]
        return urllib.parse.urlunsplit((parsed.scheme, host, parsed.path, parsed.query, parsed.fragment))
    return git_url


def _run_git(args, cwd=None, timeout=180):
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    proc = subprocess.run(
        ["git"] + list(args),
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "git command failed").strip()
        raise RuntimeError("git %s failed: %s" % (args[0], err[:300]))
    return proc.stdout.strip()


def prepare_git_repo(git_url, ref=None, token=None, cache_dir=None):
    """Clone or update a GitLab/Git repository for scanning.

    Returns (local_dir, repo_meta, cleanup_fn).
    If `cache_dir` is provided, reuses the cached clone for fast incremental/nightly scans.
    """
    tok = token or os.environ.get("PRECISA_GIT_TOKEN") or os.environ.get("GITLAB_TOKEN") or ""
    auth_url = _inject_token(git_url, tok)
    clean_url = _sanitize_url(git_url)

    is_temp = False
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
        slug = hashlib.sha256(clean_url.encode("utf-8")).hexdigest()[:16]
        repo_dir = os.path.join(os.path.abspath(cache_dir), slug)
    else:
        repo_dir = tempfile.mkdtemp(prefix="precisa_git_")
        is_temp = True

    try:
        if os.path.isdir(os.path.join(repo_dir, ".git")):
            _run_git(["remote", "set-url", "origin", auth_url], cwd=repo_dir)
            if ref:
                _run_git(["fetch", "--depth", "1", "origin", ref], cwd=repo_dir)
                _run_git(["checkout", "-f", "FETCH_HEAD"], cwd=repo_dir)
            else:
                _run_git(["fetch", "--depth", "1", "origin"], cwd=repo_dir)
                _run_git(["reset", "--hard", "FETCH_HEAD"], cwd=repo_dir)
        else:
            clone_args = ["clone", "--depth", "1"]
            if ref:
                clone_args += ["--branch", ref]
            clone_args += [auth_url, repo_dir]
            try:
                _run_git(clone_args)
            except RuntimeError:
                # Fallback if `ref` is a commit SHA rather than a branch/tag
                if ref:
                    if os.path.exists(repo_dir):
                        shutil.rmtree(repo_dir, ignore_errors=True)
                    _run_git(["clone", "--no-checkout", auth_url, repo_dir])
                    _run_git(["fetch", "--depth", "1", "origin", ref], cwd=repo_dir)
                    _run_git(["checkout", "-f", "FETCH_HEAD"], cwd=repo_dir)
                else:
                    raise

        sha = _run_git(["rev-parse", "HEAD"], cwd=repo_dir)
        branch = ref or _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_dir)
    except Exception:
        if is_temp and os.path.exists(repo_dir):
            shutil.rmtree(repo_dir, ignore_errors=True)
        raise

    def cleanup():
        if is_temp and os.path.exists(repo_dir):
            shutil.rmtree(repo_dir, ignore_errors=True)

    meta = {
        "git_url": clean_url,
        "git_ref": branch,
        "commit": sha,
        "commit_short": sha[:10],
    }
    return repo_dir, meta, cleanup
