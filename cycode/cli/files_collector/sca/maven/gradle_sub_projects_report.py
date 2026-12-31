import json
import tempfile
from pathlib import Path
from typing import NamedTuple

from cycode.cli.utils.shell_executor import shell
from cycode.logger import get_logger

logger = get_logger('Gradle Sub Projects Report')

INIT_SCRIPT_FILE_NAME = 'cycode-init.gradle'
INDEX_FILE_NAME = 'index.json'
REPORT_TASK_NAME = 'cycodeDependencies'

# The built-in "dependencies" task runs for one project only. This registers the same report for every project, so a
# single Gradle run covers them all, including projects without a build file of their own.
# The index is written before any report runs, so a project whose report failed is still known.
_INIT_SCRIPT = """\
import groovy.json.JsonOutput
import org.gradle.api.tasks.diagnostics.DependencyReportTask

// Init scripts also run for buildSrc and included builds
if (gradle.parent == null) {
    def outputDir = initscript.sourceFile.parentFile
    gradle.projectsLoaded {
        def index = []
        gradle.rootProject.allprojects.eachWithIndex { project, i ->
            def report = new File(outputDir, "report-${i}.txt")
            index << [path: project.path, dir: project.projectDir.absolutePath, report: report.name]
            project.tasks.create('cycodeDependencies', DependencyReportTask) { outputFile = report }
        }
        new File(outputDir, 'index.json').setText(JsonOutput.toJson(index), 'UTF-8')
    }
}
"""


class GradleSubProject(NamedTuple):
    path: str
    directory: Path
    report: str | None  # None when Gradle did not produce it


def collect_sub_projects(gradle_executable: str, timeout: int, working_directory: str | None) -> list[GradleSubProject]:
    """Run the dependency report of every project of the build in one Gradle run. Empty when the run failed."""
    with tempfile.TemporaryDirectory(prefix='cycode-gradle-') as output_dir:
        init_script_path = Path(output_dir, INIT_SCRIPT_FILE_NAME)
        init_script_path.write_text(_INIT_SCRIPT, encoding='UTF-8')

        command = [
            gradle_executable,
            '-I',
            str(init_script_path),
            REPORT_TASK_NAME,
            '--continue',  # one broken project must not hide the others
            '-q',
            '--console',
            'plain',
            '-Dorg.gradle.configuration-cache=false',  # the output directory is different on each run
        ]
        try:
            # None means a non-zero exit code. With --continue the reports of the other projects still exist.
            if shell(command=command, timeout=timeout, working_directory=working_directory) is None:
                logger.debug('Gradle sub projects report finished with errors')
        except Exception as e:
            logger.debug('Failed to run Gradle sub projects report', exc_info=e)
            return []

        return _read_sub_projects(Path(output_dir))


def _read_sub_projects(output_dir: Path) -> list[GradleSubProject]:
    try:
        index = json.loads((output_dir / INDEX_FILE_NAME).read_text(encoding='UTF-8'))
    except (OSError, ValueError) as e:
        logger.debug('Failed to read Gradle sub projects index', exc_info=e)
        return []

    return [
        GradleSubProject(
            path=project['path'],
            directory=Path(project['dir']).resolve(),
            report=_read_report(output_dir / project['report']),
        )
        for project in index
    ]


def _read_report(report_path: Path) -> str | None:
    try:
        return report_path.read_text(encoding='UTF-8', errors='replace').strip() or None
    except OSError:
        return None
