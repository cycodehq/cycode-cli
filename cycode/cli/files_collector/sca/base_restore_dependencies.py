from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path

import typer

from cycode.cli.models import Document
from cycode.cli.utils.path_utils import get_file_content, get_file_dir, get_path_from_context, join_paths
from cycode.cli.utils.shell_executor import shell
from cycode.logger import get_logger

logger = get_logger('SCA Restore')


def build_dep_tree_path(path: str, generated_file_name: str) -> str:
    return join_paths(get_file_dir(path), generated_file_name)


def execute_commands(
    commands: list[list[str]],
    timeout: int,
    output_file_path: str | None = None,
    working_directory: str | None = None,
) -> str | None:
    logger.debug(
        'Executing restore commands, %s',
        {
            'commands_count': len(commands),
            'timeout_sec': timeout,
            'working_directory': working_directory,
            'output_file_path': output_file_path,
        },
    )

    if not commands:
        return None

    try:
        outputs = []

        for command in commands:
            command_output = shell(command=command, timeout=timeout, working_directory=working_directory)
            if command_output is None:  # shell returns None when the command exited non-zero
                logger.debug('Restore command failed, %s', {'command': command})
                return None
            if command_output:
                outputs.append(command_output)

        joined_output = '\n'.join(outputs)

        if output_file_path:
            with open(output_file_path, 'w', encoding='UTF-8') as output_file:
                output_file.writelines(joined_output)
    except Exception as e:
        logger.debug('Unexpected error during command execution', exc_info=e)
        return None

    return joined_output


class BaseRestoreDependencies(ABC):
    def __init__(
        self, ctx: typer.Context, is_git_diff: bool, command_timeout: int, create_output_file_manually: bool = False
    ) -> None:
        self.ctx = ctx
        self.is_git_diff = is_git_diff
        self.command_timeout = command_timeout
        self.create_output_file_manually = create_output_file_manually

    def restore(self, document: Document) -> Document | None:
        return self.try_restore_dependencies(document)

    def get_additional_documents(
        self, scanned_documents: list[Document], is_ignored: Callable[[str], bool]
    ) -> list[Document]:
        """Return documents of projects that no scanned manifest represents.

        `is_ignored` tells whether the user excluded an absolute path. File discovery never saw these projects,
        so the handler has to skip the ignored ones itself, before it can fail on them.
        """
        return []

    def get_manifest_file_path(self, document: Document) -> str:
        return (
            join_paths(get_path_from_context(self.ctx), document.path) if self.ctx.obj.get('monitor') else document.path
        )

    def try_restore_dependencies(self, document: Document) -> Document | None:
        manifest_file_path = self.get_manifest_file_path(document)
        restore_file_paths = [
            build_dep_tree_path(document.absolute_path, restore_file_path_item)
            for restore_file_path_item in self.get_lock_file_names()
        ]
        restore_file_path = self.get_any_restore_file_already_exist(document, restore_file_paths)
        relative_restore_file_path = build_dep_tree_path(
            document.path, self.get_restored_lock_file_name(restore_file_path)
        )

        if not self.verify_restore_file_already_exist(restore_file_path):
            output = execute_commands(
                commands=self.get_commands(manifest_file_path),
                timeout=self.command_timeout,
                output_file_path=restore_file_path if self.create_output_file_manually else None,
                working_directory=self.get_working_directory(document),
            )
            if output is None:  # one of the commands failed
                return None
            file_was_generated = True
        else:
            file_was_generated = False
            logger.debug(
                'Lock file already exists, skipping restore commands, %s',
                {'restore_file_path': restore_file_path},
            )

        restore_file_content = get_file_content(restore_file_path)
        logger.debug(
            'Restore file loaded, %s',
            {
                'restore_file_path': restore_file_path,
                'content_size': len(restore_file_content) if restore_file_content else 0,
                'content_empty': not restore_file_content,
            },
        )

        if file_was_generated:
            try:
                Path(restore_file_path).unlink(missing_ok=True)
                logger.debug('Cleaned up generated restore file, %s', {'restore_file_path': restore_file_path})
            except Exception as e:
                logger.debug('Failed to clean up generated restore file', exc_info=e)

        return Document(relative_restore_file_path, restore_file_content, self.is_git_diff)

    def get_manifest_dir(self, document: Document) -> str | None:
        """Return the directory containing the manifest file, resolving monitor-mode paths.

        Uses the same path resolution as get_manifest_file_path() to ensure consistency.
        Falls back to document.absolute_path when the resolved manifest path is ambiguous.
        """
        manifest_file_path = self.get_manifest_file_path(document)
        if manifest_file_path:
            parent = Path(manifest_file_path).parent
            # Skip '.' (no parent) and filesystem root (its own parent)
            if parent != Path('.') and parent != parent.parent:
                return str(parent)

        base = document.absolute_path or document.path
        if base:
            parent = Path(base).parent
            if parent != Path('.') and parent != parent.parent:
                return str(parent)

        return None

    def get_working_directory(self, document: Document) -> str | None:
        return str(Path(document.absolute_path).parent)

    def get_restored_lock_file_name(self, restore_file_path: str) -> str:
        return self.get_lock_file_name()

    def get_any_restore_file_already_exist(self, document: Document, restore_file_paths: list[str]) -> str:
        for restore_file_path in restore_file_paths:
            if Path(restore_file_path).is_file():
                return restore_file_path

        return build_dep_tree_path(document.absolute_path, self.get_lock_file_name())

    @staticmethod
    def verify_restore_file_already_exist(restore_file_path: str) -> bool:
        return Path(restore_file_path).is_file()

    @abstractmethod
    def is_project(self, document: Document) -> bool:
        pass

    @abstractmethod
    def get_commands(self, manifest_file_path: str) -> list[list[str]]:
        pass

    @abstractmethod
    def get_lock_file_name(self) -> str:
        pass

    @abstractmethod
    def get_lock_file_names(self) -> list[str]:
        pass
