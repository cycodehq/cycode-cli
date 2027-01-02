import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import typer

from cycode.cli.exceptions.custom_exceptions import FileCollectionError
from cycode.cli.files_collector.sca.maven.restore_gradle_dependencies import (
    BUILD_GRADLE_DEP_TREE_FILE_NAME,
    BUILD_GRADLE_FILE_NAME,
    BUILD_GRADLE_KTS_FILE_NAME,
    GRADLE_EXECUTABLE,
    GRADLEW_BAT_FILE_NAME,
    GRADLEW_FILE_NAME,
    RestoreGradleDependencies,
)
from cycode.cli.files_collector.sca.sca_file_collector import _add_dependencies_tree_documents
from cycode.cli.models import Document

_BASE_MODULE = 'cycode.cli.files_collector.sca.base_restore_dependencies'
_REPORT_MODULE = 'cycode.cli.files_collector.sca.maven.gradle_sub_projects_report'
_COLLECTOR_MODULE = 'cycode.cli.files_collector.sca.sca_file_collector'
_GRADLE_MODULE = 'cycode.cli.files_collector.sca.maven.restore_gradle_dependencies'


@pytest.fixture
def mock_ctx(tmp_path: Path) -> typer.Context:
    ctx = MagicMock(spec=typer.Context)
    ctx.obj = {'monitor': False, 'gradle_all_sub_projects': False}
    ctx.params = {'path': str(tmp_path)}
    return ctx


@pytest.fixture
def restore_gradle(mock_ctx: typer.Context) -> RestoreGradleDependencies:
    return RestoreGradleDependencies(mock_ctx, is_git_diff=False, command_timeout=30)


class TestIsProject:
    def test_build_gradle_matches(self, restore_gradle: RestoreGradleDependencies) -> None:
        doc = Document('build.gradle', 'apply plugin: "java"\n')
        assert restore_gradle.is_project(doc) is True

    def test_build_gradle_kts_matches(self, restore_gradle: RestoreGradleDependencies) -> None:
        doc = Document('build.gradle.kts', 'plugins { java }\n')
        assert restore_gradle.is_project(doc) is True

    def test_pom_xml_does_not_match(self, restore_gradle: RestoreGradleDependencies) -> None:
        doc = Document('pom.xml', '<project/>')
        assert restore_gradle.is_project(doc) is False

    def test_settings_gradle_does_not_match(self, restore_gradle: RestoreGradleDependencies) -> None:
        doc = Document('settings.gradle', 'rootProject.name = "test"')
        assert restore_gradle.is_project(doc) is False


class TestResolveGradleExecutable:
    def test_falls_back_to_gradle_when_no_wrapper(self, restore_gradle: RestoreGradleDependencies) -> None:
        assert restore_gradle.gradle_executable == GRADLE_EXECUTABLE

    @pytest.fixture
    def wrapper_ctx(self, mock_ctx: typer.Context) -> typer.Context:
        mock_ctx.obj['allow_gradle_wrapper'] = True
        return mock_ctx

    @pytest.mark.parametrize('system', ['Linux', 'Windows'])
    def test_wrapper_is_not_used_by_default(self, mock_ctx: typer.Context, tmp_path: Path, system: str) -> None:
        (tmp_path / GRADLEW_FILE_NAME).write_text('#!/bin/sh\n')
        (tmp_path / GRADLEW_BAT_FILE_NAME).write_text('@echo off\n')
        with patch(f'{_GRADLE_MODULE}.platform.system', return_value=system):
            restore = RestoreGradleDependencies(mock_ctx, is_git_diff=False, command_timeout=30)
        assert restore.gradle_executable == GRADLE_EXECUTABLE

    def test_warns_once_about_ignored_wrapper(self, mock_ctx: typer.Context, tmp_path: Path) -> None:
        (tmp_path / GRADLEW_FILE_NAME).write_text('#!/bin/sh\n')
        with patch(f'{_GRADLE_MODULE}.platform.system', return_value='Linux'):
            restore = RestoreGradleDependencies(mock_ctx, is_git_diff=False, command_timeout=30)

        manifest = str(tmp_path / BUILD_GRADLE_FILE_NAME)
        document = Document(manifest, '', absolute_path=manifest)
        with (
            patch(f'{_BASE_MODULE}.execute_commands', return_value=None),
            patch(f'{_GRADLE_MODULE}.logger.warning') as warning,
        ):
            restore.try_restore_dependencies(document)
            restore.try_restore_dependencies(document)
        warning.assert_called_once()

    def test_prefers_gradlew_wrapper_on_posix(self, wrapper_ctx: typer.Context, tmp_path: Path) -> None:
        wrapper = tmp_path / GRADLEW_FILE_NAME
        wrapper.write_text('#!/bin/sh\n')
        with patch(f'{_GRADLE_MODULE}.platform.system', return_value='Linux'):
            restore = RestoreGradleDependencies(wrapper_ctx, is_git_diff=False, command_timeout=30)
        assert restore.gradle_executable == str(wrapper)

    def test_prefers_gradlew_bat_on_windows(self, wrapper_ctx: typer.Context, tmp_path: Path) -> None:
        wrapper = tmp_path / GRADLEW_BAT_FILE_NAME
        wrapper.write_text('@echo off\n')
        with patch(f'{_GRADLE_MODULE}.platform.system', return_value='Windows'):
            restore = RestoreGradleDependencies(wrapper_ctx, is_git_diff=False, command_timeout=30)
        assert restore.gradle_executable == str(wrapper)

    def test_posix_ignores_bat_wrapper(self, wrapper_ctx: typer.Context, tmp_path: Path) -> None:
        (tmp_path / GRADLEW_BAT_FILE_NAME).write_text('@echo off\n')
        with patch(f'{_GRADLE_MODULE}.platform.system', return_value='Linux'):
            restore = RestoreGradleDependencies(wrapper_ctx, is_git_diff=False, command_timeout=30)
        assert restore.gradle_executable == GRADLE_EXECUTABLE

    def test_wrapper_is_threaded_into_get_commands(self, wrapper_ctx: typer.Context, tmp_path: Path) -> None:
        wrapper = tmp_path / GRADLEW_FILE_NAME
        wrapper.write_text('#!/bin/sh\n')
        with patch(f'{_GRADLE_MODULE}.platform.system', return_value='Linux'):
            restore = RestoreGradleDependencies(wrapper_ctx, is_git_diff=False, command_timeout=30)
        commands = restore.get_commands(str(tmp_path / BUILD_GRADLE_FILE_NAME))
        assert commands == [[str(wrapper), '-p', str(tmp_path), 'dependencies', '-q', '--console', 'plain']]

    def test_wrapper_is_threaded_into_sub_project_commands(self, tmp_path: Path) -> None:
        wrapper = tmp_path / GRADLEW_FILE_NAME
        wrapper.write_text('#!/bin/sh\n')
        ctx = MagicMock(spec=typer.Context)
        ctx.obj = {'monitor': False, 'gradle_all_sub_projects': True, 'allow_gradle_wrapper': True}
        ctx.params = {'path': str(tmp_path)}
        module_project = tmp_path / 'module-a'
        module_project.mkdir()
        manifest = module_project / BUILD_GRADLE_FILE_NAME

        with (
            patch(f'{_GRADLE_MODULE}.platform.system', return_value='Linux'),
            patch.object(RestoreGradleDependencies, 'get_all_projects', return_value={':module-a'}),
        ):
            restore = RestoreGradleDependencies(ctx, is_git_diff=False, command_timeout=30)

        commands = restore.get_commands_for_sub_projects(str(manifest))
        assert commands == [[str(wrapper), ':module-a:dependencies', '-q', '--console', 'plain']]


class TestDefaultCommand:
    def test_uses_project_dir_instead_of_build_file(
        self, restore_gradle: RestoreGradleDependencies, tmp_path: Path
    ) -> None:
        manifest = tmp_path / 'x' / 'y' / BUILD_GRADLE_KTS_FILE_NAME

        commands = restore_gradle.get_commands(str(manifest))

        assert commands == [
            [GRADLE_EXECUTABLE, '-p', str(tmp_path / 'x' / 'y'), 'dependencies', '-q', '--console', 'plain']
        ]
        assert '-b' not in commands[0]


# The settings file moves the projectDir of ':tenant-service-implementation' to
# components/services/tenant/implementation.
_PROJECTS_OUTPUT_WITH_LOCATIONS = """
Projects:

------------------------------------------------------------
Root project 'root'
------------------------------------------------------------

Location: /repo

Project hierarchy:

Root project 'root'
+--- Project ':a'
|    \\--- Project ':a:b'
\\--- Project ':tenant-service-implementation'

Project locations:

project ':a' - /a
project ':a:b' - /a/b
project ':tenant-service-implementation' - /components/services/tenant/implementation

To see a list of the tasks of a project, run gradle <project-path>:tasks
"""

_PROJECTS_OUTPUT_WITHOUT_LOCATIONS = """
Root project 'root'
+--- Project ':a'
|    \\--- Project ':a:b'
\\--- Project ':tenant-service-implementation'
"""


def _sub_projects_restore(tmp_path: Path, projects_output: str) -> RestoreGradleDependencies:
    ctx = MagicMock(spec=typer.Context)
    ctx.obj = {'monitor': False, 'gradle_all_sub_projects': True}
    ctx.params = {'path': str(tmp_path)}
    with patch(f'{_GRADLE_MODULE}.shell', return_value=projects_output):
        return RestoreGradleDependencies(ctx, is_git_diff=False, command_timeout=30)


class TestSubProjectCommands:
    def test_remapped_project_dir_uses_real_project_path(self, tmp_path: Path) -> None:
        restore = _sub_projects_restore(tmp_path, _PROJECTS_OUTPUT_WITH_LOCATIONS)
        manifest = tmp_path / 'components' / 'services' / 'tenant' / 'implementation' / BUILD_GRADLE_FILE_NAME

        assert restore.get_commands(str(manifest)) == [
            [GRADLE_EXECUTABLE, ':tenant-service-implementation:dependencies', '-q', '--console', 'plain']
        ]

    def test_nested_project_uses_full_path(self, tmp_path: Path) -> None:
        restore = _sub_projects_restore(tmp_path, _PROJECTS_OUTPUT_WITH_LOCATIONS)
        manifest = tmp_path / 'a' / 'b' / BUILD_GRADLE_KTS_FILE_NAME

        assert restore.get_commands(str(manifest)) == [
            [GRADLE_EXECUTABLE, ':a:b:dependencies', '-q', '--console', 'plain']
        ]

    def test_root_manifest_runs_root_dependencies(self, tmp_path: Path) -> None:
        restore = _sub_projects_restore(tmp_path, _PROJECTS_OUTPUT_WITH_LOCATIONS)

        assert restore.get_commands(str(tmp_path / BUILD_GRADLE_FILE_NAME)) == [
            [GRADLE_EXECUTABLE, 'dependencies', '-q', '--console', 'plain']
        ]

    def test_manifest_outside_the_build_is_restored_on_its_own(self, tmp_path: Path) -> None:
        restore = _sub_projects_restore(tmp_path, _PROJECTS_OUTPUT_WITH_LOCATIONS)
        directory = tmp_path / 'buildSrc'

        assert restore.get_commands(str(directory / BUILD_GRADLE_FILE_NAME)) == [
            [GRADLE_EXECUTABLE, '-p', str(directory.resolve()), 'dependencies', '-q', '--console', 'plain']
        ]

    def test_relative_manifest_path_is_resolved(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        restore = _sub_projects_restore(tmp_path, _PROJECTS_OUTPUT_WITH_LOCATIONS)
        monkeypatch.chdir(tmp_path / '..')

        manifest = Path(tmp_path.name) / 'a' / BUILD_GRADLE_FILE_NAME
        assert restore.get_commands(str(manifest)) == [
            [GRADLE_EXECUTABLE, ':a:dependencies', '-q', '--console', 'plain']
        ]

    def test_parses_crlf_line_endings(self, tmp_path: Path) -> None:
        output = "Project locations:\r\n\r\nproject ':a:b' - /a/b\r\n"

        locations = RestoreGradleDependencies._parse_project_locations(output, tmp_path)

        assert locations == {tmp_path.resolve(): ':', (tmp_path / 'a' / 'b').resolve(): ':a:b'}

    def test_scan_root_in_subproject_maps_from_build_root(self, tmp_path: Path) -> None:
        output = (
            "Project ':a'\n\nProject hierarchy:\n\nProject ':a'\n\\--- Project ':a:b'\n\n"
            "Project locations:\n\nproject ':a' - /a\nproject ':a:b' - /a/b\n"
        )
        scan_root = tmp_path / 'a'

        locations = RestoreGradleDependencies._parse_project_locations(output, scan_root)

        assert locations == {
            tmp_path.resolve(): ':',
            scan_root.resolve(): ':a',
            (scan_root / 'b').resolve(): ':a:b',
        }

    @pytest.mark.skipif(sys.platform != 'win32', reason='backslash is a path separator only on Windows')
    def test_parses_windows_separators_case_insensitively(self, tmp_path: Path) -> None:
        output = "Project locations:\r\n\r\nproject ':a:b' - \\A\\B\r\n"
        restore = _sub_projects_restore(tmp_path, output)

        assert restore._get_sub_project_path(str(tmp_path / 'a' / 'b' / BUILD_GRADLE_FILE_NAME)) == ':a:b'

    def test_older_gradle_falls_back_to_directory_name(self, tmp_path: Path) -> None:
        restore = _sub_projects_restore(tmp_path, _PROJECTS_OUTPUT_WITHOUT_LOCATIONS)

        assert restore.project_locations == {}
        assert restore.get_commands(str(tmp_path / 'a' / BUILD_GRADLE_FILE_NAME)) == [
            [GRADLE_EXECUTABLE, ':a:dependencies', '-q', '--console', 'plain']
        ]
        assert restore.get_commands(str(tmp_path / BUILD_GRADLE_FILE_NAME)) == [
            [GRADLE_EXECUTABLE, 'dependencies', '-q', '--console', 'plain']
        ]
        remapped = tmp_path / 'components' / 'services' / 'tenant' / 'implementation' / BUILD_GRADLE_FILE_NAME
        assert restore.get_commands(str(remapped)) == [
            [GRADLE_EXECUTABLE, '-p', str(remapped.resolve().parent), 'dependencies', '-q', '--console', 'plain']
        ]


class TestCleanup:
    def test_generated_dep_tree_file_is_deleted_after_restore(
        self, restore_gradle: RestoreGradleDependencies, tmp_path: Path
    ) -> None:
        (tmp_path / BUILD_GRADLE_FILE_NAME).write_text('apply plugin: "java"\n')
        doc = Document(
            str(tmp_path / BUILD_GRADLE_FILE_NAME),
            'apply plugin: "java"\n',
            absolute_path=str(tmp_path / BUILD_GRADLE_FILE_NAME),
        )
        output_path = tmp_path / BUILD_GRADLE_DEP_TREE_FILE_NAME

        def side_effect(
            commands: list,
            timeout: int,
            output_file_path: str | None = None,
            working_directory: str | None = None,
        ) -> str:
            # Gradle uses create_output_file_manually=True; output_file_path is provided
            target = output_file_path or str(output_path)
            Path(target).write_text('compileClasspath - Compile classpath:\n\\--- org.example:lib:1.0\n')
            return 'dep tree output'

        with patch(f'{_BASE_MODULE}.execute_commands', side_effect=side_effect):
            result = restore_gradle.try_restore_dependencies(doc)

        assert result is not None
        assert not output_path.exists(), f'{BUILD_GRADLE_DEP_TREE_FILE_NAME} must be deleted after restore'

    def test_preexisting_dep_tree_file_is_not_deleted(
        self, restore_gradle: RestoreGradleDependencies, tmp_path: Path
    ) -> None:
        dep_tree_content = 'compileClasspath - Compile classpath:\n\\--- org.example:lib:1.0\n'
        (tmp_path / BUILD_GRADLE_FILE_NAME).write_text('apply plugin: "java"\n')
        output_path = tmp_path / BUILD_GRADLE_DEP_TREE_FILE_NAME
        output_path.write_text(dep_tree_content)
        doc = Document(
            str(tmp_path / BUILD_GRADLE_FILE_NAME),
            'apply plugin: "java"\n',
            absolute_path=str(tmp_path / BUILD_GRADLE_FILE_NAME),
        )

        result = restore_gradle.try_restore_dependencies(doc)

        assert result is not None
        assert output_path.exists(), f'Pre-existing {BUILD_GRADLE_DEP_TREE_FILE_NAME} must not be deleted'

    def test_kts_build_file_also_cleaned_up(self, restore_gradle: RestoreGradleDependencies, tmp_path: Path) -> None:
        (tmp_path / BUILD_GRADLE_KTS_FILE_NAME).write_text('plugins { java }\n')
        doc = Document(
            str(tmp_path / BUILD_GRADLE_KTS_FILE_NAME),
            'plugins { java }\n',
            absolute_path=str(tmp_path / BUILD_GRADLE_KTS_FILE_NAME),
        )
        output_path = tmp_path / BUILD_GRADLE_DEP_TREE_FILE_NAME

        def side_effect(
            commands: list,
            timeout: int,
            output_file_path: str | None = None,
            working_directory: str | None = None,
        ) -> str:
            target = output_file_path or str(output_path)
            Path(target).write_text('compileClasspath\n')
            return 'output'

        with patch(f'{_BASE_MODULE}.execute_commands', side_effect=side_effect):
            result = restore_gradle.try_restore_dependencies(doc)

        assert result is not None
        assert not output_path.exists(), f'{BUILD_GRADLE_DEP_TREE_FILE_NAME} must be deleted after restore'


_TREE = "compileClasspath - Compile classpath for source set 'main'.\n\\--- {}"
_NO_DEPENDENCIES = 'No configurations'


class TestSubProjectsReport:
    """Sub-projects restored from one Gradle run, mostly ones without a build file of their own."""

    @staticmethod
    def _collect(
        tmp_path: Path,
        projects: list[tuple[str, str, str | None]],
        *,
        exit_ok: bool = True,
        relative_paths: bool = False,
        **ctx_obj: bool,
    ) -> dict[str, str]:
        """Scan the root build.gradle, with Gradle reporting `projects`: (project path, directory, report).

        `relative_paths` scans documents the way a repository scan in monitor mode does.
        """
        (tmp_path / BUILD_GRADLE_FILE_NAME).touch()
        for _, directory, _ in projects:
            (tmp_path / directory).mkdir(parents=True, exist_ok=True)

        def fake_shell(command: list[str], **_: object) -> str | None:
            output_dir = Path(command[command.index('-I') + 1]).parent
            index = []
            for i, (path, directory, report) in enumerate(projects):
                index.append({'path': path, 'dir': str(tmp_path / directory), 'report': f'report-{i}.txt'})
                if report is not None:
                    (output_dir / f'report-{i}.txt').write_text(report)
            (output_dir / 'index.json').write_text(json.dumps(index))
            return '' if exit_ok else None

        ctx = MagicMock(spec=typer.Context)
        ctx.obj = {'monitor': False, 'gradle_all_sub_projects': True, **ctx_obj}
        ctx.params = {'path': str(tmp_path)}
        documents = [
            Document(str(file.relative_to(tmp_path)) if relative_paths else str(file), '', absolute_path=str(file))
            for file in sorted(tmp_path.rglob(BUILD_GRADLE_FILE_NAME))
        ]
        with (
            patch(f'{_GRADLE_MODULE}.shell', return_value=_PROJECTS_OUTPUT_WITHOUT_LOCATIONS),
            patch(f'{_REPORT_MODULE}.shell', side_effect=fake_shell) as report_shell,
            patch(f'{_BASE_MODULE}.shell', return_value=None),
        ):
            _add_dependencies_tree_documents(ctx, documents)

        report_shell.assert_called_once()
        assert report_shell.call_args.kwargs['timeout'] == 180 * 3
        return {
            Path(document.path).relative_to('' if relative_paths else tmp_path).as_posix(): document.content
            for document in documents
        }

    @pytest.mark.parametrize(
        ('monitor', 'relative_paths'),
        [
            pytest.param(False, False, id='default'),
            pytest.param(True, False, id='monitor path scan'),
            pytest.param(True, True, id='monitor repository scan'),
        ],
    )
    def test_sub_project_without_build_file_is_attached_to_the_root(
        self, tmp_path: Path, monitor: bool, relative_paths: bool
    ) -> None:
        tree = _TREE.format('org.example:lib:1.0')
        documents = self._collect(
            tmp_path,
            [(':', '', _NO_DEPENDENCIES), (':server:proxy', 'server/proxy', tree)],
            monitor=monitor,
            relative_paths=relative_paths,
        )

        assert documents == {
            BUILD_GRADLE_FILE_NAME: '',
            BUILD_GRADLE_DEP_TREE_FILE_NAME: f'{_NO_DEPENDENCIES}\n\n{tree}',
        }
        assert list((tmp_path / 'server' / 'proxy').iterdir()) == []

    def test_nested_and_remapped_build_files_are_restored_without_locations(self, tmp_path: Path) -> None:
        for directory in ('a/b', 'elsewhere/impl'):
            (tmp_path / directory).mkdir(parents=True)
            (tmp_path / directory / BUILD_GRADLE_FILE_NAME).touch()

        documents = self._collect(
            tmp_path,
            [
                (':', '', _NO_DEPENDENCIES),
                (':a:b', 'a/b', _TREE.format('org.example:nested:1.0')),
                (':moved', 'elsewhere/impl', _TREE.format('org.example:moved:1.0')),
            ],
        )

        assert 'org.example:nested' in documents[f'a/b/{BUILD_GRADLE_DEP_TREE_FILE_NAME}']
        assert 'org.example:moved' in documents[f'elsewhere/impl/{BUILD_GRADLE_DEP_TREE_FILE_NAME}']
        assert documents[BUILD_GRADLE_DEP_TREE_FILE_NAME] == _NO_DEPENDENCIES

    def test_versions_of_the_root_and_of_each_sub_project_are_kept(self, tmp_path: Path) -> None:
        trees = [_TREE.format(f'org.example:lib:{version}.0') for version in (1, 2, 3)]
        documents = self._collect(tmp_path, [(':', '', trees[0]), (':a', 'a', trees[1]), (':b', 'b', trees[2])])

        assert documents[BUILD_GRADLE_DEP_TREE_FILE_NAME] == '\n\n'.join(trees)

    def test_project_without_dependencies_is_not_added(self, tmp_path: Path) -> None:
        documents = self._collect(tmp_path, [(':', '', _NO_DEPENDENCIES), (':group', 'group', _NO_DEPENDENCIES)])

        assert documents[BUILD_GRADLE_DEP_TREE_FILE_NAME] == _NO_DEPENDENCIES

    def test_failed_root_does_not_hide_the_sub_projects(self, tmp_path: Path) -> None:
        tree = _TREE.format('org.example:lib:1.0')
        documents = self._collect(tmp_path, [(':', '', None), (':a', 'a', tree)], exit_ok=False)

        assert documents[BUILD_GRADLE_DEP_TREE_FILE_NAME] == tree

    def test_failed_root_stops_the_scan_with_stop_on_error(self, tmp_path: Path) -> None:
        with pytest.raises(FileCollectionError, match=BUILD_GRADLE_FILE_NAME):
            self._collect(
                tmp_path,
                [(':', '', None), (':a', 'a', _TREE.format('org.example:lib:1.0'))],
                exit_ok=False,
                stop_on_error=True,
            )

    def test_failed_project_does_not_hide_the_others(self, tmp_path: Path) -> None:
        documents = self._collect(
            tmp_path,
            [(':', '', _NO_DEPENDENCIES), (':bad', 'bad', None), (':ok', 'ok', _TREE.format('org.example:lib:1.0'))],
            exit_ok=False,
        )

        assert 'org.example:lib' in documents[BUILD_GRADLE_DEP_TREE_FILE_NAME]

    def test_failed_project_stops_the_scan_with_stop_on_error(self, tmp_path: Path) -> None:
        with pytest.raises(FileCollectionError, match=':bad'):
            self._collect(tmp_path, [(':', '', _NO_DEPENDENCIES), (':bad', 'bad', None)], stop_on_error=True)

    def test_cycodeignore_applies_to_sub_projects_without_build_file(self, tmp_path: Path) -> None:
        (tmp_path / '.cycodeignore').write_text('ignored/\n')
        documents = self._collect(
            tmp_path,
            [
                (':', '', _NO_DEPENDENCIES),
                (':ignored', 'ignored', _TREE.format('org.example:ignored:1.0')),
                (':kept', 'kept', _TREE.format('org.example:kept:1.0')),
            ],
        )

        assert 'org.example:kept' in documents[BUILD_GRADLE_DEP_TREE_FILE_NAME]
        assert 'org.example:ignored' not in documents[BUILD_GRADLE_DEP_TREE_FILE_NAME]

    def test_failed_project_in_cycodeignore_does_not_stop_the_scan(self, tmp_path: Path) -> None:
        (tmp_path / '.cycodeignore').write_text('legacy/\n')
        documents = self._collect(
            tmp_path, [(':', '', _NO_DEPENDENCIES), (':legacy', 'legacy', None)], stop_on_error=True
        )

        assert set(documents) == {BUILD_GRADLE_FILE_NAME, BUILD_GRADLE_DEP_TREE_FILE_NAME}

    def test_failed_project_in_excluded_path_does_not_stop_the_scan(self, tmp_path: Path) -> None:
        legacy = str(tmp_path / 'legacy')
        with patch(
            f'{_COLLECTOR_MODULE}.is_path_configured_in_exclusions', side_effect=lambda _, path: path.startswith(legacy)
        ):
            documents = self._collect(
                tmp_path, [(':', '', _NO_DEPENDENCIES), (':legacy', 'legacy', None)], stop_on_error=True
            )

        assert set(documents) == {BUILD_GRADLE_FILE_NAME, BUILD_GRADLE_DEP_TREE_FILE_NAME}

    def test_user_provided_tree_wins(self, tmp_path: Path) -> None:
        (tmp_path / 'a').mkdir()
        (tmp_path / 'a' / BUILD_GRADLE_DEP_TREE_FILE_NAME).write_text(_TREE.format('org.example:provided:1.0'))
        documents = self._collect(
            tmp_path, [(':', '', _NO_DEPENDENCIES), (':a', 'a', _TREE.format('org.example:resolved:1.0'))]
        )

        assert 'org.example:provided' in documents[BUILD_GRADLE_DEP_TREE_FILE_NAME]
        assert 'org.example:resolved' not in documents[BUILD_GRADLE_DEP_TREE_FILE_NAME]

    def test_sub_projects_are_added_to_a_user_provided_root_tree(self, tmp_path: Path) -> None:
        provided_tree = _TREE.format('org.example:provided:1.0')
        (tmp_path / BUILD_GRADLE_DEP_TREE_FILE_NAME).write_text(provided_tree)
        tree = _TREE.format('org.example:lib:1.0')
        documents = self._collect(tmp_path, [(':', '', _TREE.format('org.example:resolved:1.0')), (':a', 'a', tree)])

        assert documents[BUILD_GRADLE_DEP_TREE_FILE_NAME] == f'{provided_tree}\n\n{tree}'
        assert (tmp_path / BUILD_GRADLE_DEP_TREE_FILE_NAME).read_text() == provided_tree

    def test_warns_when_a_root_lock_file_hides_the_sub_projects(self, tmp_path: Path) -> None:
        (tmp_path / 'gradle.lockfile').touch()
        with patch(f'{_GRADLE_MODULE}.logger') as logger:
            self._collect(tmp_path, [(':', '', _NO_DEPENDENCIES), (':a', 'a', _TREE.format('org.example:lib:1.0'))])

        assert 'gradle.lockfile' in logger.warning.call_args.args[0]

    def test_falls_back_to_a_run_per_manifest_when_the_report_fails(self, tmp_path: Path) -> None:
        restore = _sub_projects_restore(tmp_path, _PROJECTS_OUTPUT_WITH_LOCATIONS)
        manifest = tmp_path / 'a' / BUILD_GRADLE_FILE_NAME
        manifest.parent.mkdir()
        manifest.touch()

        with (
            patch(f'{_REPORT_MODULE}.shell', side_effect=typer.Abort('timed out')),
            patch(f'{_BASE_MODULE}.shell', return_value='tree') as shell,
        ):
            document = restore.restore(Document(str(manifest), '', absolute_path=str(manifest)))

        assert document.content == 'tree'
        assert shell.call_args.kwargs['command'][1] == ':a:dependencies'


class TestOtherBuilds:
    """Builds that are not part of the one at the scan root: buildSrc, included builds and separate builds."""

    @staticmethod
    def _scan(
        tmp_path: Path, builds: dict[str, list[tuple[str, str, str]]], **ctx_obj: bool
    ) -> tuple[dict[str, str], list[str], list[list[str]]]:
        """Scan every build.gradle. `builds` maps a build directory to its (project path, directory, report) list.

        Returns the documents, the directories a report ran in, and the commands that ran for one manifest.
        """
        report_dirs = []
        manifest_commands = []

        def fake_report_shell(command: list[str], working_directory: str, **_: object) -> str | None:
            build = Path(working_directory).resolve().relative_to(tmp_path.resolve()).as_posix()
            report_dirs.append(build)
            if build not in builds:
                return None
            output_dir = Path(command[command.index('-I') + 1]).parent
            index = []
            for i, (path, directory, report) in enumerate(builds[build]):
                index.append({'path': path, 'dir': str(tmp_path / directory), 'report': f'report-{i}.txt'})
                (output_dir / f'report-{i}.txt').write_text(report)
            (output_dir / 'index.json').write_text(json.dumps(index))
            return ''

        def fake_manifest_shell(command: list[str], **_: object) -> str:
            manifest_commands.append(command)
            return _TREE.format('org.example:own-run:1.0')

        ctx = MagicMock(spec=typer.Context)
        ctx.obj = {'monitor': False, 'gradle_all_sub_projects': True, 'stop_on_error': True, **ctx_obj}
        ctx.params = {'path': str(tmp_path)}
        documents = [
            Document(str(file), '', absolute_path=str(file)) for file in sorted(tmp_path.rglob(BUILD_GRADLE_FILE_NAME))
        ]
        with (
            patch(f'{_GRADLE_MODULE}.shell', return_value=_PROJECTS_OUTPUT_WITHOUT_LOCATIONS),
            patch(f'{_REPORT_MODULE}.shell', side_effect=fake_report_shell),
            patch(f'{_BASE_MODULE}.shell', side_effect=fake_manifest_shell),
        ):
            _add_dependencies_tree_documents(ctx, documents)

        contents = {Path(document.path).relative_to(tmp_path).as_posix(): document.content for document in documents}
        return contents, report_dirs, manifest_commands

    @staticmethod
    def _touch(tmp_path: Path, *files: str) -> None:
        for file in files:
            (tmp_path / file).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / file).touch()

    def test_build_src_without_settings_is_restored(self, tmp_path: Path) -> None:
        self._touch(tmp_path, 'settings.gradle', 'build.gradle', 'buildSrc/build.gradle')

        documents, report_dirs, commands = self._scan(tmp_path, {'.': [(':', '', _NO_DEPENDENCIES)]})

        assert 'org.example:own-run' in documents[f'buildSrc/{BUILD_GRADLE_DEP_TREE_FILE_NAME}']
        assert report_dirs == ['.']
        assert [command[1:3] for command in commands] == [['-p', str((tmp_path / 'buildSrc').resolve())]]

    @pytest.mark.parametrize('settings_file', ['settings.gradle', 'settings.gradle.kts'])
    def test_included_build_is_restored_with_its_sub_projects(self, tmp_path: Path, settings_file: str) -> None:
        self._touch(tmp_path, 'settings.gradle', 'build.gradle', f'libs/{settings_file}', 'libs/build.gradle')
        (tmp_path / 'libs' / 'a').mkdir()

        documents, report_dirs, commands = self._scan(
            tmp_path,
            {
                '.': [(':', '', _NO_DEPENDENCIES)],
                'libs': [
                    (':', 'libs', _TREE.format('org.example:libs:1.0')),
                    (':a', 'libs/a', _TREE.format('org.example:a:1.0')),
                ],
            },
        )

        assert 'org.example:libs' in documents[f'libs/{BUILD_GRADLE_DEP_TREE_FILE_NAME}']
        assert 'org.example:a' in documents[f'libs/{BUILD_GRADLE_DEP_TREE_FILE_NAME}']
        assert documents[BUILD_GRADLE_DEP_TREE_FILE_NAME] == _NO_DEPENDENCIES
        assert report_dirs == ['.', 'libs']
        assert commands == []

    def test_separate_builds_are_restored_once_each(self, tmp_path: Path) -> None:
        self._touch(
            tmp_path, 'a/settings.gradle', 'a/build.gradle', 'a/x/build.gradle', 'b/settings.gradle', 'b/build.gradle'
        )

        documents, report_dirs, commands = self._scan(
            tmp_path,
            {
                'a': [
                    (':', 'a', _TREE.format('org.example:a:1.0')),
                    (':x', 'a/x', _TREE.format('org.example:x:1.0')),
                ],
                'b': [(':', 'b', _TREE.format('org.example:b:1.0'))],
            },
        )

        for directory, name in (('a', 'a'), ('a/x', 'x'), ('b', 'b')):
            assert f'org.example:{name}:' in documents[f'{directory}/{BUILD_GRADLE_DEP_TREE_FILE_NAME}']
        assert report_dirs == ['.', 'a', 'b']
        assert commands == []

    @pytest.mark.parametrize('root_is_ignored', [False, True])
    def test_warns_when_the_root_has_no_build_file_to_attach_to(self, tmp_path: Path, root_is_ignored: bool) -> None:
        self._touch(tmp_path, 'settings.gradle', 'a/build.gradle')
        (tmp_path / 'b').mkdir()
        if root_is_ignored:
            self._touch(tmp_path, 'build.gradle')
            (tmp_path / '.cycodeignore').write_text('/build.gradle\n')

        with patch(f'{_GRADLE_MODULE}.logger') as logger:
            documents, _, _ = self._scan(
                tmp_path,
                {
                    '.': [
                        (':', '', _NO_DEPENDENCIES),
                        (':a', 'a', _TREE.format('org.example:a:1.0')),
                        (':b', 'b', _TREE.format('org.example:b:1.0')),
                    ]
                },
            )

        assert 'org.example:b' not in documents[f'a/{BUILD_GRADLE_DEP_TREE_FILE_NAME}']
        assert logger.warning.call_args.args[1]['projects'] == [':b']

    def test_other_build_falls_back_to_its_own_run_when_the_report_fails(self, tmp_path: Path) -> None:
        self._touch(tmp_path, 'settings.gradle', 'build.gradle', 'libs/settings.gradle', 'libs/build.gradle')

        documents, _, commands = self._scan(tmp_path, {'.': [(':', '', _NO_DEPENDENCIES)]})

        assert 'org.example:own-run' in documents[f'libs/{BUILD_GRADLE_DEP_TREE_FILE_NAME}']
        assert [command[1:3] for command in commands] == [['-p', str((tmp_path / 'libs').resolve())]]


def test_wrapper_path_is_absolute_for_a_relative_scan_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    wrapper = GRADLEW_BAT_FILE_NAME if sys.platform == 'win32' else GRADLEW_FILE_NAME
    (tmp_path / 'repo').mkdir()
    (tmp_path / 'repo' / wrapper).touch()
    monkeypatch.chdir(tmp_path)
    ctx = MagicMock(spec=typer.Context)
    ctx.obj = {'allow_gradle_wrapper': True}
    ctx.params = {'path': 'repo'}

    executable = RestoreGradleDependencies(ctx, is_git_diff=False, command_timeout=30).gradle_executable

    assert Path(executable).is_absolute()
    assert Path(executable).samefile(tmp_path / 'repo' / wrapper)
