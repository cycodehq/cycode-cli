import os
from collections.abc import Callable
from functools import cache
from typing import TYPE_CHECKING

import typer

from cycode.cli import consts
from cycode.cli.exceptions.custom_exceptions import FileCollectionError
from cycode.cli.files_collector.file_excluder import is_path_configured_in_exclusions
from cycode.cli.files_collector.repository_documents import get_file_content_from_commit_path
from cycode.cli.files_collector.sca.base_restore_dependencies import BaseRestoreDependencies
from cycode.cli.files_collector.sca.go.restore_go_dependencies import RestoreGoDependencies
from cycode.cli.files_collector.sca.maven.restore_gradle_dependencies import RestoreGradleDependencies
from cycode.cli.files_collector.sca.maven.restore_maven_dependencies import RestoreMavenDependencies
from cycode.cli.files_collector.sca.npm.restore_bun_dependencies import RestoreBunDependencies
from cycode.cli.files_collector.sca.npm.restore_deno_dependencies import RestoreDenoDependencies
from cycode.cli.files_collector.sca.npm.restore_npm_dependencies import RestoreNpmDependencies
from cycode.cli.files_collector.sca.npm.restore_pnpm_dependencies import RestorePnpmDependencies
from cycode.cli.files_collector.sca.npm.restore_yarn_dependencies import RestoreYarnDependencies
from cycode.cli.files_collector.sca.npm.workspace import clear_cache as clear_npm_workspace_cache
from cycode.cli.files_collector.sca.nuget.restore_nuget_dependencies import RestoreNugetDependencies
from cycode.cli.files_collector.sca.php.restore_composer_dependencies import RestoreComposerDependencies
from cycode.cli.files_collector.sca.python.restore_pip_dependencies import RestorePipDependencies
from cycode.cli.files_collector.sca.python.restore_pipenv_dependencies import RestorePipenvDependencies
from cycode.cli.files_collector.sca.python.restore_poetry_dependencies import RestorePoetryDependencies
from cycode.cli.files_collector.sca.python.restore_uv_dependencies import RestoreUvDependencies
from cycode.cli.files_collector.sca.ruby.restore_ruby_dependencies import RestoreRubyDependencies
from cycode.cli.files_collector.sca.sbt.restore_sbt_dependencies import RestoreSbtDependencies
from cycode.cli.models import Document
from cycode.cli.utils.git_proxy import git_proxy
from cycode.cli.utils.ignore_utils import IgnoreFilterManager
from cycode.cli.utils.path_utils import (
    get_file_content,
    get_file_dir,
    get_path_from_context,
    get_scan_roots_from_context,
    is_outside_of_roots,
    join_paths,
)
from cycode.cli.utils.scan_utils import is_cycodeignore_allowed_by_scan_config
from cycode.logger import get_logger

if TYPE_CHECKING:
    from git import Repo

BUILD_DEP_TREE_TIMEOUT = 180


logger = get_logger('SCA File Collector')


def _add_ecosystem_related_files_if_exists(
    documents: list[Document],
    repo: 'Repo | None' = None,
    commit_rev: str | None = None,
    working_copy_root: str | None = None,
) -> None:
    documents_to_add: list[Document] = []
    for doc in documents:
        ecosystem = _get_project_file_ecosystem(doc)
        if ecosystem is None:
            logger.debug('Failed to resolve project file ecosystem: %s', doc.path)
            continue

        documents_to_add.extend(
            _get_doc_ecosystem_related_project_files(doc, documents, ecosystem, commit_rev, repo, working_copy_root)
        )

    documents.extend(documents_to_add)


def perform_sca_pre_commit_range_scan_actions(
    path: str,
    from_commit_documents: list[Document],
    from_commit_rev: str,
    to_commit_documents: list[Document],
    to_commit_rev: str,
) -> None:
    repo = git_proxy.get_repo(path)
    _add_ecosystem_related_files_if_exists(from_commit_documents, repo, from_commit_rev)
    _add_ecosystem_related_files_if_exists(to_commit_documents, repo, to_commit_rev)


def perform_sca_pre_commit_scan_actions(
    repo_path: str, from_ref_documents: list[Document], base_ref: str, working_copy_documents: list[Document]
) -> None:
    """Add ecosystem-related project files for a pre-commit-style scan (staged-index-or-working-tree vs `base_ref`).

    `base_ref` can be any ref, not just HEAD -- covers both the default pre-commit hook flow and
    the opt-in `--base-ref`/`--include-unstaged` flags.
    """
    repo = git_proxy.get_repo(repo_path)
    _add_ecosystem_related_files_if_exists(from_ref_documents, repo, base_ref)
    # working copy documents reflect the live filesystem (staged, or staged+unstaged), so their
    # related project files must also be read from disk, not from a commit tree.
    _add_ecosystem_related_files_if_exists(working_copy_documents, working_copy_root=repo.working_dir)


def _get_doc_ecosystem_related_project_files(
    doc: Document,
    documents: list[Document],
    ecosystem: str,
    commit_rev: str | None,
    repo: 'Repo | None',
    working_copy_root: str | None = None,
) -> list[Document]:
    documents_to_add: list[Document] = []
    for ecosystem_project_file in consts.PROJECT_FILES_BY_ECOSYSTEM_MAP.get(ecosystem):
        file_to_search = join_paths(get_file_dir(doc.path), ecosystem_project_file)
        if not _is_project_file_exists_in_documents(documents, file_to_search):
            if repo:
                file_content = get_file_content_from_commit_path(repo, commit_rev, file_to_search)
            elif working_copy_root and is_outside_of_roots(file_to_search, (working_copy_root,)):
                logger.debug('Skipping a project file outside of the repository: %s', file_to_search)
                continue
            else:
                file_content = get_file_content(file_to_search)

            if file_content is not None:
                documents_to_add.append(Document(file_to_search, file_content))

    return documents_to_add


def _is_project_file_exists_in_documents(documents: list[Document], file: str) -> bool:
    return any(doc for doc in documents if file == doc.path)


def _get_project_file_ecosystem(document: Document) -> str | None:
    for ecosystem, project_files in consts.PROJECT_FILES_BY_ECOSYSTEM_MAP.items():
        for project_file in project_files:
            if document.path.endswith(project_file):
                return ecosystem
    return None


def _get_manifest_file_path(document: Document, is_monitor_action: bool, project_path: str) -> str:
    return join_paths(project_path, document.path) if is_monitor_action else document.path


def _is_lock_file_outside_of_scan(ctx: typer.Context, lock_file_path: str) -> bool:
    """Tell whether a lock file that a restore handler read is a symlink that leads outside of the scan."""
    scan_roots = get_scan_roots_from_context(ctx)
    if not scan_roots:
        return False

    absolute_path = _get_manifest_file_path(
        Document(lock_file_path, None), ctx.obj.get('monitor', False), get_path_from_context(ctx)
    )
    # A generated file is already deleted here. It can be legitimately placed outside, in a linked build directory
    return os.path.isfile(absolute_path) and is_outside_of_roots(absolute_path, scan_roots)


def _try_restore_dependencies(
    ctx: typer.Context,
    restore_dependencies: 'BaseRestoreDependencies',
    document: Document,
) -> Document | None:
    if not restore_dependencies.is_project(document):
        return None

    restore_dependencies_document = restore_dependencies.restore(document)
    if restore_dependencies_document is None:
        logger.warning(
            'Error occurred while trying to generate dependencies tree, %s',
            {'filename': document.path, 'handler': type(restore_dependencies).__name__},
        )
        if ctx.obj.get('stop_on_error', False):
            raise FileCollectionError(
                f'Failed to generate dependencies tree for {document.path} using {type(restore_dependencies).__name__}'
            )
        return None

    if _is_lock_file_outside_of_scan(ctx, restore_dependencies_document.path):
        logger.warning(
            'Skipping a lock file that points outside of the scanned path: %s', restore_dependencies_document.path
        )
        return None

    if restore_dependencies_document.content is None:
        logger.warning(
            'Error occurred while trying to generate dependencies tree, %s',
            {'filename': document.path, 'handler': type(restore_dependencies).__name__},
        )
        restore_dependencies_document.content = ''
    else:
        is_monitor_action = ctx.obj.get('monitor', False)
        project_path = get_path_from_context(ctx)

        manifest_file_path = _get_manifest_file_path(document, is_monitor_action, project_path)
        logger.debug('Succeeded to generate dependencies tree on path: %s', manifest_file_path)

    return restore_dependencies_document


def _get_ignore_check(ctx: typer.Context) -> Callable[[str], bool]:
    """Return a check of the user's exclusions for absolute paths that file discovery never saw."""
    scan_root = get_path_from_context(ctx)

    @cache
    def get_ignore_filter() -> IgnoreFilterManager | None:
        if not scan_root or not is_cycodeignore_allowed_by_scan_config(ctx):
            return None

        return IgnoreFilterManager.build(
            path=scan_root, global_ignore_file_paths=[join_paths(scan_root, consts.CYCODEIGNORE_FILENAME)]
        )

    def is_ignored(path: str) -> bool:
        if is_path_configured_in_exclusions(consts.SCA_SCAN_TYPE, path):
            return True

        ignore_filter = get_ignore_filter()
        return ignore_filter is not None and bool(ignore_filter.is_ignored(os.path.relpath(path, scan_root)))

    return is_ignored


def _get_restore_handlers(ctx: typer.Context, is_git_diff: bool) -> list[BaseRestoreDependencies]:
    build_dep_tree_timeout = int(os.getenv('CYCODE_BUILD_DEP_TREE_TIMEOUT_SECONDS', BUILD_DEP_TREE_TIMEOUT))
    logger.debug(
        'SCA restore handler timeout, %s',
        {
            'timeout_sec': build_dep_tree_timeout,
            'source': 'env' if os.getenv('CYCODE_BUILD_DEP_TREE_TIMEOUT_SECONDS') else 'default',
        },
    )
    return [
        RestoreGradleDependencies(ctx, is_git_diff, build_dep_tree_timeout, is_ignored=_get_ignore_check(ctx)),
        RestoreMavenDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestoreSbtDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestoreGoDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestoreNugetDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestoreYarnDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestorePnpmDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestoreBunDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestoreDenoDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestoreNpmDependencies(ctx, is_git_diff, build_dep_tree_timeout),  # Must be after Yarn, Pnpm & Bun for fallback
        RestoreRubyDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestoreUvDependencies(ctx, is_git_diff, build_dep_tree_timeout),  # Must be before Poetry for pyproject.toml
        RestorePoetryDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestorePipDependencies(ctx, is_git_diff, build_dep_tree_timeout),  # Must be after Uv & Poetry (pyproject.toml)
        RestorePipenvDependencies(ctx, is_git_diff, build_dep_tree_timeout),
        RestoreComposerDependencies(ctx, is_git_diff, build_dep_tree_timeout),
    ]


def _add_dependencies_tree_documents(
    ctx: typer.Context, documents_to_scan: list[Document], is_git_diff: bool = False
) -> None:
    logger.debug(
        'Adding dependencies tree documents, %s',
        {'documents_count': len(documents_to_scan), 'is_git_diff': is_git_diff},
    )

    clear_npm_workspace_cache()

    documents_to_add: dict[str, Document] = {document.path: document for document in documents_to_scan}
    restore_dependencies_list = _get_restore_handlers(ctx, is_git_diff)

    for restore_dependencies in restore_dependencies_list:
        for document in documents_to_scan:
            restore_dependencies_document = _try_restore_dependencies(ctx, restore_dependencies, document)
            if restore_dependencies_document is None:
                continue

            if restore_dependencies_document.path in documents_to_add:
                # Lockfile was already collected during file discovery, so we skip adding it again
                logger.debug(
                    'Lockfile already exists in scan, skipping duplicate document, %s',
                    {'path': restore_dependencies_document.path, 'source': 'restore'},
                )
            else:
                logger.debug('Adding dependencies tree document, %s', restore_dependencies_document.path)
                documents_to_add[restore_dependencies_document.path] = restore_dependencies_document

    logger.debug('Finished adding dependencies tree documents, %s', {'documents_count': len(documents_to_add)})

    # mutate original list using slice assignment
    documents_to_scan[:] = list(documents_to_add.values())


def add_sca_dependencies_tree_documents_if_needed(
    ctx: typer.Context, scan_type: str, documents_to_scan: list[Document], is_git_diff: bool = False
) -> None:
    no_restore = ctx.obj.get('no_restore', False)
    if scan_type == consts.SCA_SCAN_TYPE and not no_restore:
        _add_dependencies_tree_documents(ctx, documents_to_scan, is_git_diff)
