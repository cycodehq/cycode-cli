import os
import platform
import re
from collections.abc import Callable
from pathlib import Path

import typer

from cycode.cli.exceptions.custom_exceptions import FileCollectionError
from cycode.cli.files_collector.sca.base_restore_dependencies import BaseRestoreDependencies, build_dep_tree_path
from cycode.cli.files_collector.sca.maven.gradle_sub_projects_report import GradleSubProject, collect_sub_projects
from cycode.cli.models import Document
from cycode.cli.utils.path_utils import get_file_content, get_path_from_context
from cycode.cli.utils.shell_executor import shell
from cycode.logger import get_logger

logger = get_logger('Gradle Restore')

BUILD_GRADLE_FILE_NAME = 'build.gradle'
BUILD_GRADLE_KTS_FILE_NAME = 'build.gradle.kts'
SETTINGS_GRADLE_FILE_NAME = 'settings.gradle'
SETTINGS_GRADLE_KTS_FILE_NAME = 'settings.gradle.kts'
BUILD_GRADLE_DEP_TREE_FILE_NAME = 'gradle-dependencies-generated.txt'
GRADLE_LOCK_FILE_NAME = 'gradle.lockfile'
ALL_PROJECTS_REGEX = r"[+-]{3} Project '(.*?)'"
PROJECT_LOCATION_REGEX = r"^project '(.+?)' - (.+?)\s*$"
CURRENT_PROJECT_REGEX = r"^Project '(.+?)'\s*$"
ROOT_PROJECT_PATH = ':'
DEPENDENCY_LINE_MARKER = '--- '

GRADLE_EXECUTABLE = 'gradle'
GRADLEW_FILE_NAME = 'gradlew'
GRADLEW_BAT_FILE_NAME = 'gradlew.bat'


class RestoreGradleDependencies(BaseRestoreDependencies):
    def __init__(
        self,
        ctx: typer.Context,
        is_git_diff: bool,
        command_timeout: int,
        projects: set[str] | None = None,
        is_ignored: Callable[[str], bool] = lambda _: False,
    ) -> None:
        super().__init__(ctx, is_git_diff, command_timeout, create_output_file_manually=True)
        # File discovery never sees a project without a build file, so its exclusions are checked here
        self._is_ignored = is_ignored
        self._ignored_wrapper_path: str | None = None
        self.gradle_executable = self._resolve_gradle_executable()
        if projects is None:
            projects = set()
        self.project_locations: dict[Path, str] = {}
        self.projects = self.get_all_projects() if self.is_gradle_sub_projects() else projects
        # A repository can hold more builds than the one at the scan root: buildSrc, included builds, separate builds
        self._sub_projects_by_build: dict[Path, list[GradleSubProject]] = {}

    def _resolve_gradle_executable(self) -> str:
        scan_root = get_path_from_context(self.ctx)
        if scan_root:
            wrapper_name = GRADLEW_BAT_FILE_NAME if platform.system() == 'Windows' else GRADLEW_FILE_NAME
            wrapper_path = os.path.join(scan_root, wrapper_name)
            if os.path.isfile(wrapper_path):
                if self.ctx.obj.get('allow_gradle_wrapper', False):
                    return os.path.abspath(wrapper_path)  # Gradle also runs from other directories
                self._ignored_wrapper_path = wrapper_path
        return GRADLE_EXECUTABLE

    def is_gradle_sub_projects(self) -> bool:
        return self.ctx.obj.get('gradle_all_sub_projects', False)

    def is_project(self, document: Document) -> bool:
        return document.path.endswith(BUILD_GRADLE_FILE_NAME) or document.path.endswith(BUILD_GRADLE_KTS_FILE_NAME)

    def _warn_about_ignored_wrapper(self) -> None:
        if self._ignored_wrapper_path:
            logger.warning(
                'Using the system Gradle instead of the Gradle wrapper of the scanned project, %s. '
                'If you trust this project, use --allow-gradle-wrapper to run its wrapper',
                self._ignored_wrapper_path,
            )
            self._ignored_wrapper_path = None  # warn once per scan

    def try_restore_dependencies(self, document: Document) -> Document | None:
        self._warn_about_ignored_wrapper()
        if not self.is_gradle_sub_projects():
            return super().try_restore_dependencies(document)

        # The fallback runs Gradle for this manifest alone
        restored_document = self._get_document_from_report(document) or super().try_restore_dependencies(document)
        return self._attach_projects_without_build_file(document, restored_document)

    def _attach_projects_without_build_file(
        self, document: Document, restored_document: Document | None
    ) -> Document | None:
        """Add the trees of sub projects that have no build file to the tree of the root build file.

        Cycode reads a dependencies tree only next to a build file, and the root one is where such projects are
        configured, directly or through a script it applies.
        """
        manifest_dir = Path(self.get_manifest_file_path(document)).parent.resolve()
        reports = self._get_reports_without_build_file(manifest_dir)
        if not reports:
            return restored_document

        if restored_document is None:
            if self.ctx.obj.get('stop_on_error', False):
                return None
            logger.warning('Failed to generate dependencies tree of the root Gradle project, %s', document.path)

        if (manifest_dir / GRADLE_LOCK_FILE_NAME).is_file():
            logger.warning(
                'Gradle projects without a build file may be missing from the results, because Cycode reads the '
                'gradle.lockfile of the root project instead of the dependencies tree, %s',
                document.path,
            )

        root_report = restored_document.content if restored_document else None
        return Document(
            build_dep_tree_path(document.path, self.get_lock_file_name()),
            '\n\n'.join(report for report in (root_report, *reports) if report),
            self.is_git_diff,
        )

    def _get_reports_without_build_file(self, root_dir: Path) -> list[str]:
        """Return the trees of the projects without a build file, in the build whose root is this directory."""
        reports = []
        for sub_projects in self._sub_projects_by_build.values():
            if self._get_root_dir(sub_projects) != root_dir:
                continue

            for directory, project_path in self._get_projects_without_build_file(sub_projects).items():
                # A tree provided by the user wins
                report = get_file_content(directory / BUILD_GRADLE_DEP_TREE_FILE_NAME) or self._get_report(directory)
                if report is None:
                    logger.warning(
                        'Failed to generate dependencies tree for Gradle project, %s', {'project': project_path}
                    )
                    if self.ctx.obj.get('stop_on_error', False):
                        raise FileCollectionError(
                            f'Failed to generate dependencies tree for Gradle project {project_path}'
                        )
                elif DEPENDENCY_LINE_MARKER in report:  # a project that only groups other projects has none
                    reports.append(report)

        return reports

    def _get_projects_without_build_file(self, sub_projects: list[GradleSubProject]) -> dict[Path, str]:
        """Map the directory of each scanned project without a build file to its Gradle project path."""
        projects = {}
        for project in sub_projects:
            if (
                project.path != ROOT_PROJECT_PATH
                and project.directory not in projects
                and not self._has_build_file(project.directory)
                and self._is_scanned(project.directory, (BUILD_GRADLE_FILE_NAME, BUILD_GRADLE_DEP_TREE_FILE_NAME))
            ):
                projects[project.directory] = project.path

        return projects

    def _is_scanned(self, directory: Path, file_names: tuple[str, ...]) -> bool:
        """Tell whether the directory is inside the scan root and the user excluded none of these files in it."""
        scan_root = Path(get_path_from_context(self.ctx) or '.')
        if not directory.is_relative_to(scan_root.resolve()):
            return False

        absolute_dir = scan_root / directory.relative_to(scan_root.resolve())
        return not any(self._is_ignored(str(absolute_dir / name)) for name in file_names)

    @staticmethod
    def _get_root_dir(sub_projects: list[GradleSubProject]) -> Path | None:
        return next((project.directory for project in sub_projects if project.path == ROOT_PROJECT_PATH), None)

    def _warn_about_projects_without_root_build_file(self, sub_projects: list[GradleSubProject]) -> None:
        root_dir = self._get_root_dir(sub_projects)
        if root_dir is None or any(
            (root_dir / name).is_file() and self._is_scanned(root_dir, (name,))
            for name in (BUILD_GRADLE_FILE_NAME, BUILD_GRADLE_KTS_FILE_NAME)
        ):
            return

        skipped_projects = list(self._get_projects_without_build_file(sub_projects).values())
        if skipped_projects:
            logger.warning(
                'Skipping Gradle projects without a build file, because the root project has none in the scan, %s',
                {'root': str(root_dir), 'projects': skipped_projects},
            )

    def _get_document_from_report(self, document: Document) -> Document | None:
        manifest_dir = Path(self.get_manifest_file_path(document)).parent.resolve()
        if not any(project.directory == manifest_dir for project in self._get_sub_projects()):
            self._collect_other_build(manifest_dir)

        if (manifest_dir / BUILD_GRADLE_DEP_TREE_FILE_NAME).is_file():
            return None  # a tree provided by the user wins

        report = self._get_report(manifest_dir)
        if report is None:
            return None

        return Document(build_dep_tree_path(document.path, self.get_lock_file_name()), report, self.is_git_diff)

    def _get_report(self, directory: Path) -> str | None:
        # Several projects can share a directory
        projects = [project for project in self._get_sub_projects() if project.directory == directory]
        if not projects or any(project.report is None for project in projects):
            return None

        return '\n\n'.join(project.report for project in projects)

    def _get_sub_projects(self) -> list[GradleSubProject]:
        """Return the projects of every build collected so far, starting with the build at the scan root."""
        if not self._sub_projects_by_build:
            self._collect_scan_root_build()

        return [project for projects in self._sub_projects_by_build.values() for project in projects]

    def _collect_scan_root_build(self) -> None:
        scan_root = get_path_from_context(self.ctx)
        build_dir = Path(scan_root or '.').resolve()
        sub_projects = collect_sub_projects(
            self.gradle_executable,
            # One run does the work of a run per project
            timeout=self.command_timeout * max(len(self.projects), 1),
            working_directory=scan_root,
        )
        self._sub_projects_by_build[build_dir] = sub_projects
        self._warn_about_projects_without_root_build_file(sub_projects)
        if sub_projects:
            # Unlike "gradle projects", exact on every Gradle version
            self.project_locations = {project.directory: project.path for project in sub_projects}
        elif self._has_settings_file(build_dir) or self._has_build_file(build_dir):
            logger.warning('Failed to list Gradle sub projects. Only projects with a build file will be restored')
        else:
            logger.debug('No Gradle build at the scan root')

    def _collect_other_build(self, manifest_dir: Path) -> None:
        """Collect the build that owns a manifest which is not part of the builds collected so far."""
        build_dir = self._find_other_build_dir(manifest_dir)
        if build_dir is None or build_dir in self._sub_projects_by_build:
            return

        self._sub_projects_by_build[build_dir] = []
        try:
            output = shell(
                command=[self.gradle_executable, 'projects'],
                timeout=self.command_timeout,
                working_directory=str(build_dir),
            )
        except Exception as e:
            logger.debug('Failed to list the projects of a Gradle build', exc_info=e)
            return

        if output is None:
            return

        self._sub_projects_by_build[build_dir] = collect_sub_projects(
            self.gradle_executable,
            timeout=self.command_timeout * max(len(set(re.findall(ALL_PROJECTS_REGEX, output))), 1),
            working_directory=str(build_dir),
        )
        self._warn_about_projects_without_root_build_file(self._sub_projects_by_build[build_dir])

    def _find_other_build_dir(self, manifest_dir: Path) -> Path | None:
        """Return the closest directory with a settings file, below the scan root."""
        scan_root = Path(get_path_from_context(self.ctx) or '.').resolve()
        for directory in (manifest_dir, *manifest_dir.parents):
            if scan_root not in directory.parents:
                return None
            if self._has_settings_file(directory):
                return directory

        return None

    @staticmethod
    def _has_build_file(directory: Path) -> bool:
        return any((directory / name).is_file() for name in (BUILD_GRADLE_FILE_NAME, BUILD_GRADLE_KTS_FILE_NAME))

    @staticmethod
    def _has_settings_file(directory: Path) -> bool:
        return any((directory / name).is_file() for name in (SETTINGS_GRADLE_FILE_NAME, SETTINGS_GRADLE_KTS_FILE_NAME))

    def get_commands(self, manifest_file_path: str) -> list[list[str]]:
        if self.is_gradle_sub_projects():
            return self.get_commands_for_sub_projects(manifest_file_path)

        return self._get_commands_for_directory(str(Path(manifest_file_path).parent))

    def _get_commands_for_directory(self, manifest_dir: str) -> list[list[str]]:
        # Gradle finds the root settings file above it and selects the project whose projectDir
        # is that directory.
        return [[self.gradle_executable, '-p', manifest_dir, 'dependencies', '-q', '--console', 'plain']]

    def get_lock_file_name(self) -> str:
        return BUILD_GRADLE_DEP_TREE_FILE_NAME

    def get_lock_file_names(self) -> list[str]:
        return [self.get_lock_file_name()]

    def get_working_directory(self, document: Document) -> str | None:
        return get_path_from_context(self.ctx) if self.is_gradle_sub_projects() else None

    def get_all_projects(self) -> set[str]:
        scan_root = get_path_from_context(self.ctx)
        output = shell(
            command=[self.gradle_executable, 'projects'],
            timeout=self.command_timeout,
            working_directory=scan_root,
        )
        if not output:
            return set()

        if scan_root:
            self.project_locations = self._parse_project_locations(output, Path(scan_root))

        return set(re.findall(ALL_PROJECTS_REGEX, output))

    @staticmethod
    def _parse_project_locations(output: str, scan_root: Path) -> dict[Path, str]:
        """Map each project directory to its Gradle project path, from the "Project locations" section."""
        # A location starts with a separator ("/x/y"). Strip it, or pathlib treats it as an absolute path.
        relative_dirs = {
            project_path: Path(relative_dir.lstrip('/\\'))
            for project_path, relative_dir in re.findall(PROJECT_LOCATION_REGEX, output, flags=re.MULTILINE)
        }
        if not relative_dirs:
            return {}

        build_root = RestoreGradleDependencies._find_build_root(output, scan_root, relative_dirs)
        locations = {(build_root / relative_dir).resolve(): path for path, relative_dir in relative_dirs.items()}
        locations[build_root] = ROOT_PROJECT_PATH
        return locations

    @staticmethod
    def _find_build_root(output: str, scan_root: Path, relative_dirs: dict[str, Path]) -> Path:
        build_root = scan_root.resolve()
        current_project = re.search(CURRENT_PROJECT_REGEX, output, flags=re.MULTILINE)
        if current_project and current_project.group(1) in relative_dirs:
            for _ in relative_dirs[current_project.group(1)].parts:
                build_root = build_root.parent

        return build_root

    def _get_sub_project_path(self, manifest_file_path: str) -> str | None:
        manifest_dir = Path(manifest_file_path).parent
        if self.project_locations:
            return self.project_locations.get(manifest_dir.resolve())

        scan_root = get_path_from_context(self.ctx)
        if self.projects and scan_root and manifest_dir.resolve() == Path(scan_root).resolve():
            return ROOT_PROJECT_PATH

        project_path = f':{manifest_dir.name}'
        return project_path if project_path in self.projects else None

    def get_commands_for_sub_projects(self, manifest_file_path: str) -> list[list[str]]:
        project_path = self._get_sub_project_path(manifest_file_path)
        if project_path is None:
            # Not part of the build at the scan root, for example buildSrc or an included build.
            # The command runs from the scan root, so the path must be absolute.
            logger.debug(
                'Manifest does not match a project of the main Gradle build, restoring it on its own, %s',
                {'manifest_file_path': manifest_file_path},
            )
            return self._get_commands_for_directory(str(Path(manifest_file_path).resolve().parent))

        task = 'dependencies' if project_path == ROOT_PROJECT_PATH else f'{project_path}:dependencies'
        return [[self.gradle_executable, task, '-q', '--console', 'plain']]
