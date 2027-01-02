import re
from urllib.parse import urlparse, urlunparse

from cycode.logger import get_logger

logger = get_logger('URL Utils')

_SSH_SCHEMES = {'ssh', 'git+ssh', 'ssh+git'}
# user:password@host/path and token@host/path without a scheme. In git@host:path the username is a part of the address
_SCHEMELESS_CREDENTIALS_REGEX = re.compile(r'^(?:[^/\\@:]+:[^/\\@]+@|[^/\\@:]+@(?=[^/\\@:]+(?:/|$)))')


def _sanitize_schemeless_url(url: str) -> str:
    """Sanitize scp-style URLs (git@host:path), host/path URLs and local paths."""
    # The fragment is kept because '#' is common in local paths
    return _SCHEMELESS_CREDENTIALS_REGEX.sub('', url.split('?', maxsplit=1)[0])


def sanitize_repository_url(url: str | None) -> str | None:
    """Remove credentials (username, password, tokens) from repository URL.

    This function sanitizes repository URLs to prevent sending PAT tokens or other
    credentials to the API. The query string and the fragment are removed because they can hold tokens
    and don't identify the repository. The username of SSH URLs is kept because it is part of the address.

    Args:
        url: Repository URL that may contain credentials (e.g., https://token@github.com/user/repo.git)

    Returns:
        Sanitized URL without credentials (e.g., https://github.com/user/repo.git).
        None if input is None, or if the URL is malformed and its credentials can't be reliably removed.

    Examples:
        >>> sanitize_repository_url('https://token@github.com/user/repo.git')
        'https://github.com/user/repo.git'
        >>> sanitize_repository_url('https://github.com/user/repo.git?access_token=token')
        'https://github.com/user/repo.git'
        >>> sanitize_repository_url('ssh://git:password@github.com/user/repo.git')
        'ssh://git@github.com/user/repo.git'
        >>> sanitize_repository_url('git@github.com:user/repo.git')
        'git@github.com:user/repo.git'
        >>> sanitize_repository_url('https://user:token@github.com:bad-port/user/repo.git')
        None
    """
    if not url:
        return url

    if '://' not in url:
        return _sanitize_schemeless_url(url)

    try:
        parsed = urlparse(url)
        _ = parsed.port  # raises ValueError when the port is invalid
    except ValueError:
        # The error message can hold a part of the credentials, so it must not be logged
        logger.debug('Failed to parse repository URL, omitting it')
        return None

    user_info, _, host = parsed.netloc.rpartition('@')
    netloc = host.lower()
    if user_info and parsed.scheme in _SSH_SCHEMES:
        username = user_info.split(':', maxsplit=1)[0]
        netloc = f'{username}@{netloc}'

    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, '', ''))
