import os
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from git import Repo

from cycode.cli import consts
from cycode.cli.files_collector.commit_range_documents import (
    _get_default_branches_for_merge_base,
    calculate_pre_push_commit_range,
    calculate_pre_receive_commit_range,
    collect_commit_range_diff_documents,
    get_diff_file_path,
    get_pre_commit_framework_push_range,
    get_pre_commit_modified_documents,
    get_safe_head_reference_for_diff,
    get_staged_diff_index,
    parse_commit_range,
    parse_pre_push_input,
    parse_pre_receive_input,
)
from cycode.cli.utils.path_utils import get_path_by_os

DUMMY_SHA_0 = '0' * 40
DUMMY_SHA_1 = '1' * 40
DUMMY_SHA_2 = '2' * 40
DUMMY_SHA_A = 'a' * 40
DUMMY_SHA_B = 'b' * 40
DUMMY_SHA_C = 'c' * 40


@contextmanager
def git_repository(path: str) -> Generator[Repo, None, None]:
    """Context manager for Git repositories that ensures proper cleanup on Windows."""
    # Ensure the initialized repository uses 'main' as the default branch
    repo = Repo.init(path, b='main')
    try:
        yield repo
    finally:
        # Properly close the repository to release file handles
        repo.close()


@contextmanager
def temporary_git_repository() -> Generator[tuple[str, Repo], None, None]:
    """Combined context manager for temporary directory with Git repository."""
    with tempfile.TemporaryDirectory() as temp_dir, git_repository(temp_dir) as repo:
        yield temp_dir, repo


class TestGetSafeHeadReferenceForDiff:
    """Test the safe HEAD reference functionality for git diff operations."""

    def test_returns_head_when_repository_has_commits(self) -> None:
        """Test that HEAD is returned when the repository has existing commits."""
        with temporary_git_repository() as (temp_dir, repo):
            test_file = os.path.join(temp_dir, 'test.py')
            with open(test_file, 'w') as f:
                f.write("print('test')")

            repo.index.add(['test.py'])
            repo.index.commit('Initial commit')

            result = get_safe_head_reference_for_diff(repo)
            assert result == consts.GIT_HEAD_COMMIT_REV

    def test_returns_empty_tree_hash_when_repository_has_no_commits(self) -> None:
        """Test that an empty tree hash is returned when the repository has no commits."""
        with temporary_git_repository() as (_temp_dir, repo):
            result = get_safe_head_reference_for_diff(repo)
            expected_empty_tree_hash = consts.GIT_EMPTY_TREE_OBJECT
            assert result == expected_empty_tree_hash


class TestIndexDiffWithSafeHeadReference:
    """Test that index.diff works correctly with the safe head reference."""

    def test_index_diff_works_on_bare_repository(self) -> None:
        """Test that index.diff works on repositories with no commits."""
        with temporary_git_repository() as (temp_dir, repo):
            test_file = os.path.join(temp_dir, 'staged_file.py')
            with open(test_file, 'w') as f:
                f.write("print('staged content')")

            repo.index.add(['staged_file.py'])

            head_ref, diff_index = get_staged_diff_index(repo)

            assert head_ref == consts.GIT_EMPTY_TREE_OBJECT
            assert len(diff_index) == 1
            diff = diff_index[0]
            assert diff.b_path == 'staged_file.py'
            # staged content must be an addition, not a removal
            assert b"+print('staged content')" in diff.diff

    def test_index_diff_works_on_repository_with_commits(self) -> None:
        """Test that index.diff continues to work on repositories with existing commits."""
        with temporary_git_repository() as (temp_dir, repo):
            initial_file = os.path.join(temp_dir, 'initial.py')
            with open(initial_file, 'w') as f:
                f.write("print('initial')")

            repo.index.add(['initial.py'])
            repo.index.commit('Initial commit')

            new_file = os.path.join(temp_dir, 'new_file.py')
            with open(new_file, 'w') as f:
                f.write("print('new file')")

            with open(initial_file, 'w') as f:
                f.write("print('modified initial')")

            repo.index.add(['new_file.py', 'initial.py'])

            head_ref, diff_index = get_staged_diff_index(repo)

            assert len(diff_index) == 2
            file_paths = {diff.b_path or diff.a_path for diff in diff_index}
            assert 'new_file.py' in file_paths
            assert 'initial.py' in file_paths
            assert head_ref == consts.GIT_HEAD_COMMIT_REV
            # staged content must be additions, not removals
            patches = b''.join(diff.diff for diff in diff_index)
            assert b"+print('new file')" in patches
            assert b"+print('modified initial')" in patches

    def test_sequential_operations_on_same_repository(self) -> None:
        """Test behavior when transitioning from bare to committed repository."""
        with temporary_git_repository() as (temp_dir, repo):
            test_file = os.path.join(temp_dir, 'test.py')
            with open(test_file, 'w') as f:
                f.write("print('test')")

            repo.index.add(['test.py'])

            head_ref_before, diff_before = get_staged_diff_index(repo)

            expected_empty_tree = consts.GIT_EMPTY_TREE_OBJECT
            assert head_ref_before == expected_empty_tree
            assert len(diff_before) == 1

            repo.index.commit('First commit')

            new_file = os.path.join(temp_dir, 'new.py')
            with open(new_file, 'w') as f:
                f.write("print('new')")

            repo.index.add(['new.py'])

            head_ref_after, diff_after = get_staged_diff_index(repo)

            assert head_ref_after == consts.GIT_HEAD_COMMIT_REV
            assert len(diff_after) == 1
            assert diff_after[0].b_path == 'new.py'


def test_git_mv_pre_commit_scan() -> None:
    with temporary_git_repository() as (temp_dir, repo):
        newfile_path = os.path.join(temp_dir, 'NEWFILE.txt')
        with open(newfile_path, 'w') as f:
            f.write('test content')

        repo.index.add(['NEWFILE.txt'])
        repo.index.commit('init')

        # Rename file but don't commit (this is the pre-commit scenario)
        renamed_path = os.path.join(temp_dir, 'RENAMED.txt')
        os.rename(newfile_path, renamed_path)
        repo.index.remove(['NEWFILE.txt'])
        repo.index.add(['RENAMED.txt'])

        _, diff_index = get_staged_diff_index(repo)

        for diff in diff_index:
            file_path = get_path_by_os(get_diff_file_path(diff, repo=repo))
            assert file_path == renamed_path


@pytest.mark.parametrize(
    'diff_config',
    [
        pytest.param({'noprefix': 'true'}, id='noprefix'),
        pytest.param({'srcPrefix': 'old/', 'dstPrefix': 'new/'}, id='custom-prefixes'),
    ],
)
def test_staged_diff_keeps_paths_with_non_default_diff_prefix_config(diff_config: dict[str, str]) -> None:
    """User-level `diff.*` prefix settings must not hide staged files from the pre-commit scan."""
    with temporary_git_repository() as (temp_dir, repo):
        with repo.config_writer() as config:
            for key, value in diff_config.items():
                config.set_value('diff', key, value)

        with open(os.path.join(temp_dir, 'first.txt'), 'w') as f:
            f.write('first')
        repo.index.add(['first.txt'])
        repo.index.commit('init')

        with open(os.path.join(temp_dir, 'second.txt'), 'w') as f:
            f.write('second')
        repo.index.add(['second.txt'])

        _, diff_index = get_staged_diff_index(repo)

        assert [get_diff_file_path(diff, relative=True) for diff in diff_index] == ['second.txt']


class TestGetDiffFilePath:
    """Test the get_diff_file_path function with various diff scenarios."""

    def test_diff_with_b_blob_and_working_tree(self) -> None:
        """Test that blob.abspath is returned when b_blob is available and repo has a working tree."""
        with temporary_git_repository() as (temp_dir, repo):
            test_file = os.path.join(temp_dir, 'test_file.py')
            with open(test_file, 'w') as f:
                f.write("print('original content')")

            repo.index.add(['test_file.py'])
            repo.index.commit('Initial commit')

            with open(test_file, 'w') as f:
                f.write("print('modified content')")

            repo.index.add(['test_file.py'])

            # Get diff of staged changes
            head_ref = get_safe_head_reference_for_diff(repo)
            diff_index = repo.index.diff(head_ref)

            assert len(diff_index) == 1

            result = get_diff_file_path(diff_index[0], repo=repo)

            assert result == test_file
            assert os.path.isabs(result)

    def test_diff_with_a_blob_only_and_working_tree(self) -> None:
        """Test that a_blob.abspath is used when b_blob is None but a_blob exists."""
        with temporary_git_repository() as (temp_dir, repo):
            test_file = os.path.join(temp_dir, 'to_delete.py')
            with open(test_file, 'w') as f:
                f.write("print('will be deleted')")

            repo.index.add(['to_delete.py'])
            repo.index.commit('Initial commit')

            os.remove(test_file)
            repo.index.remove(['to_delete.py'])

            # Get diff of staged changes
            head_ref = get_safe_head_reference_for_diff(repo)
            diff_index = repo.index.diff(head_ref)

            assert len(diff_index) == 1

            result = get_diff_file_path(diff_index[0], repo=repo)

            assert result == test_file
            assert os.path.isabs(result)

    def test_diff_with_b_path_fallback(self) -> None:
        """Test that b_path is used with working_tree_dir when blob is not available."""
        with temporary_git_repository() as (temp_dir, repo):
            test_file = os.path.join(temp_dir, 'new_file.py')
            with open(test_file, 'w') as f:
                f.write("print('new file')")

            repo.index.add(['new_file.py'])

            # for new files, there's no a_blob
            head_ref = get_safe_head_reference_for_diff(repo)
            diff_index = repo.index.diff(head_ref)
            diff = diff_index[0]

            assert len(diff_index) == 1

            result = get_diff_file_path(diff, repo=repo)
            assert result == test_file
            assert os.path.isabs(result)

            result = get_diff_file_path(diff, relative=True, repo=repo)
            assert test_file.endswith(result)
            assert not os.path.isabs(result)

    def test_diff_with_a_path_fallback(self) -> None:
        """Test that a_path is used when b_path is None."""
        with temporary_git_repository() as (temp_dir, repo):
            test_file = os.path.join(temp_dir, 'deleted_file.py')
            with open(test_file, 'w') as f:
                f.write("print('will be deleted')")

            repo.index.add(['deleted_file.py'])
            repo.index.commit('Initial commit')

            # for deleted files, b_path might be None, so a_path should be used
            os.remove(test_file)
            repo.index.remove(['deleted_file.py'])

            head_ref = get_safe_head_reference_for_diff(repo)
            diff_index = repo.index.diff(head_ref)

            assert len(diff_index) == 1
            diff = diff_index[0]

            result = get_diff_file_path(diff, repo=repo)
            assert result == test_file
            assert os.path.isabs(result)

            result = get_diff_file_path(diff, relative=True, repo=repo)
            assert test_file.endswith(result)
            assert not os.path.isabs(result)

    def test_diff_without_repo(self) -> None:
        """Test behavior when repo is None."""
        with temporary_git_repository() as (temp_dir, repo):
            test_file = os.path.join(temp_dir, 'test.py')
            with open(test_file, 'w') as f:
                f.write("print('test')")

            repo.index.add(['test.py'])
            head_ref = get_safe_head_reference_for_diff(repo)
            diff_index = repo.index.diff(head_ref)

            assert len(diff_index) == 1
            diff = diff_index[0]

            result = get_diff_file_path(diff, repo=None)

            expected_path = diff.b_path or diff.a_path
            assert result == expected_path
            assert not os.path.isabs(result)

    def test_diff_with_bare_repository(self) -> None:
        """Test behavior when the repository has no working tree directory."""
        with tempfile.TemporaryDirectory() as temp_dir:
            bare_repo = Repo.init(temp_dir, bare=True)

            try:
                # Create a regular repo to push to the bare repo
                with tempfile.TemporaryDirectory() as work_dir:
                    work_repo = Repo.init(work_dir, b='main')
                    try:
                        test_file = os.path.join(work_dir, 'test.py')
                        with open(test_file, 'w') as f:
                            f.write("print('test')")

                        work_repo.index.add(['test.py'])
                        work_repo.index.commit('Initial commit')

                        work_repo.create_remote('origin', temp_dir)
                        work_repo.remotes.origin.push('main:main')

                        with open(test_file, 'w') as f:
                            f.write("print('modified')")
                        work_repo.index.add(['test.py'])

                        # Get diff
                        diff_index = work_repo.index.diff('HEAD')
                        assert len(diff_index) == 1
                        diff = diff_index[0]

                        # Test with bare repo (no working_tree_dir)
                        result = get_diff_file_path(diff, repo=bare_repo)

                        # Should return a relative path since bare repo has no working tree
                        expected_path = diff.b_path or diff.a_path
                        assert result == expected_path
                        assert not os.path.isabs(result)
                    finally:
                        work_repo.close()
            finally:
                bare_repo.close()

    def test_diff_with_no_paths(self) -> None:
        """Test behavior when the diff has neither a_path nor b_path."""
        with temporary_git_repository() as (_temp_dir, repo):

            class MockDiff:
                def __init__(self) -> None:
                    self.a_path = None
                    self.b_path = None
                    self.a_blob = None
                    self.b_blob = None

            result = get_diff_file_path(MockDiff(), repo=repo)
            assert result is None


class TestParsePrePushInput:
    """Test the parse_pre_push_input function with various pre-push hook input scenarios."""

    def test_parse_single_push_input(self) -> None:
        """Test parsing a single branch push input."""
        pre_push_input = 'refs/heads/main 1234567890abcdef refs/heads/main 0987654321fedcba'

        with patch('sys.stdin', StringIO(pre_push_input)):
            result = parse_pre_push_input()
            assert result == 'refs/heads/main 1234567890abcdef refs/heads/main 0987654321fedcba'

    def test_parse_multiple_push_input_returns_first_line(self) -> None:
        """Test parsing multiple branch push input returns only the first line."""
        pre_push_input = """refs/heads/main 1234567890abcdef refs/heads/main 0987654321fedcba
refs/heads/feature 1111111111111111 refs/heads/feature 2222222222222222"""

        with patch('sys.stdin', StringIO(pre_push_input)):
            result = parse_pre_push_input()
            assert result == 'refs/heads/main 1234567890abcdef refs/heads/main 0987654321fedcba'

    def test_parse_new_branch_push_input(self) -> None:
        """Test parsing input for pushing a new branch (remote object name is all zeros)."""
        pre_push_input = f'refs/heads/feature 1234567890abcdef refs/heads/feature {consts.EMPTY_COMMIT_SHA}'

        with patch('sys.stdin', StringIO(pre_push_input)):
            result = parse_pre_push_input()
            assert result == pre_push_input

    def test_parse_branch_deletion_input(self) -> None:
        """Test parsing input for deleting a branch (local object name is all zeros)."""
        pre_push_input = f'refs/heads/feature {consts.EMPTY_COMMIT_SHA} refs/heads/feature 1234567890abcdef'

        with patch('sys.stdin', StringIO(pre_push_input)):
            result = parse_pre_push_input()
            assert result == pre_push_input

    def test_parse_empty_input_returns_none(self) -> None:
        """Test that empty input returns None instead of raising."""
        with patch('sys.stdin', StringIO('')):
            assert parse_pre_push_input() is None

    def test_parse_whitespace_only_input_returns_none(self) -> None:
        """Test that whitespace-only input returns None instead of raising."""
        with patch('sys.stdin', StringIO('   \n\t  ')):
            assert parse_pre_push_input() is None


class TestGetDefaultBranchesForMergeBase:
    """Test the _get_default_branches_for_merge_base function with various scenarios."""

    def test_environment_variable_override(self) -> None:
        """Test that the environment variable takes precedence."""
        with (
            temporary_git_repository() as (_temp_dir, repo),
            patch.dict(os.environ, {consts.CYCODE_DEFAULT_BRANCH_ENV_VAR_NAME: 'custom-main'}),
        ):
            branches = _get_default_branches_for_merge_base(repo)
            assert branches[0] == 'custom-main'
            assert 'origin/main' in branches  # Fallbacks should still be included

    def test_git_symbolic_ref_success(self) -> None:
        """Test getting default branch via git symbolic-ref."""
        with temporary_git_repository() as (_temp_dir, _repo):
            # Create a mock repo with a git interface that returns origin/main
            mock_repo = Mock()
            mock_repo.git.symbolic_ref.return_value = 'refs/remotes/origin/main'

            branches = _get_default_branches_for_merge_base(mock_repo)
            assert 'origin/main' in branches
            assert 'main' in branches

    def test_git_symbolic_ref_with_master(self) -> None:
        """Test getting default branch via git symbolic-ref when it's master."""
        with temporary_git_repository() as (_temp_dir, _repo):
            # Create a mock repo with a git interface that returns origin/master
            mock_repo = Mock()
            mock_repo.git.symbolic_ref.return_value = 'refs/remotes/origin/master'

            branches = _get_default_branches_for_merge_base(mock_repo)
            assert 'origin/master' in branches
            assert 'master' in branches

    def test_git_remote_show_fallback(self) -> None:
        """Test fallback to git remote show when symbolic-ref fails."""
        with temporary_git_repository() as (_temp_dir, _repo):
            # Create a mock repo where symbolic-ref fails but the remote show succeeds
            mock_repo = Mock()
            mock_repo.git.symbolic_ref.side_effect = Exception('symbolic-ref failed')
            remote_output = """* remote origin
  Fetch URL: https://github.com/user/repo.git
  Push  URL: https://github.com/user/repo.git
  HEAD branch: develop
  Remote branches:
    develop tracked
    main    tracked"""
            mock_repo.git.remote.return_value = remote_output

            branches = _get_default_branches_for_merge_base(mock_repo)
            assert 'origin/develop' in branches
            assert 'develop' in branches

    def test_both_git_methods_fail_fallback_to_hardcoded(self) -> None:
        """Test fallback to hardcoded branches when both Git methods fail."""
        with temporary_git_repository() as (_temp_dir, _repo):
            # Create a mock repo where both Git methods fail
            mock_repo = Mock()
            mock_repo.git.symbolic_ref.side_effect = Exception('symbolic-ref failed')
            mock_repo.git.remote.side_effect = Exception('remote show failed')

            branches = _get_default_branches_for_merge_base(mock_repo)
            # Should contain fallback branches
            assert 'origin/main' in branches
            assert 'origin/master' in branches
            assert 'main' in branches
            assert 'master' in branches

    def test_no_duplicates_in_branch_list(self) -> None:
        """Test that duplicate branches are not added to the list."""
        with temporary_git_repository() as (_temp_dir, _repo):
            # Create a mock repo that returns main (which is also in fallback list)
            mock_repo = Mock()
            mock_repo.git.symbolic_ref.return_value = 'refs/remotes/origin/main'

            branches = _get_default_branches_for_merge_base(mock_repo)
            # Count occurrences of origin/main - should be exactly 1
            assert branches.count('origin/main') == 1
            assert branches.count('main') == 1

    def test_env_var_plus_git_detection(self) -> None:
        """Test combination of environment variable and git detection."""
        with temporary_git_repository() as (_temp_dir, _repo):
            mock_repo = Mock()
            mock_repo.git.symbolic_ref.return_value = 'refs/remotes/origin/develop'

            with patch.dict(os.environ, {consts.CYCODE_DEFAULT_BRANCH_ENV_VAR_NAME: 'origin/custom'}):
                branches = _get_default_branches_for_merge_base(mock_repo)
                # Env var should be first
                assert branches[0] == 'origin/custom'
                # Git detected branches should also be present
                assert 'origin/develop' in branches
                assert 'develop' in branches

    def test_malformed_symbolic_ref_response(self) -> None:
        """Test handling of malformed symbolic-ref response."""
        with temporary_git_repository() as (_temp_dir, _repo):
            # Create a mock repo that returns a malformed response
            mock_repo = Mock()
            mock_repo.git.symbolic_ref.return_value = 'malformed-response'

            branches = _get_default_branches_for_merge_base(mock_repo)
            # Should fall back to hardcoded branches
            assert 'origin/main' in branches
            assert 'origin/master' in branches


class TestCalculatePrePushCommitRange:
    """Test the calculate_pre_push_commit_range function with various Git repository scenarios."""

    def test_calculate_range_for_existing_branch_update(self) -> None:
        """Test calculating commit range for updating an existing branch."""
        push_details = 'refs/heads/main 1234567890abcdef refs/heads/main 0987654321fedcba'

        result = calculate_pre_push_commit_range(push_details)
        assert result == '0987654321fedcba..1234567890abcdef'

    def test_calculate_range_for_branch_deletion_returns_none(self) -> None:
        """Test that branch deletion returns None (no scanning needed)."""
        push_details = f'refs/heads/feature {consts.EMPTY_COMMIT_SHA} refs/heads/feature 1234567890abcdef'

        result = calculate_pre_push_commit_range(push_details)
        assert result is None

    def test_calculate_range_for_new_branch_with_merge_base(self) -> None:
        """Test calculating commit range for a new branch when merge base is found."""
        with temporary_git_repository() as (temp_dir, repo):
            # Create initial commit on main
            test_file = os.path.join(temp_dir, 'main.py')
            with open(test_file, 'w') as f:
                f.write("print('main')")

            repo.index.add(['main.py'])
            main_commit = repo.index.commit('Initial commit on main')

            # Create and switch to a feature branch
            feature_branch = repo.create_head('feature')
            feature_branch.checkout()

            # Add commits to a feature branch
            feature_file = os.path.join(temp_dir, 'feature.py')
            with open(feature_file, 'w') as f:
                f.write("print('feature')")

            repo.index.add(['feature.py'])
            feature_commit = repo.index.commit('Add feature')

            # Switch back to the default branch to simulate pushing the feature branch
            repo.heads.main.checkout()

            # Test new branch push
            push_details = f'refs/heads/feature {feature_commit.hexsha} refs/heads/feature {consts.EMPTY_COMMIT_SHA}'

            with patch('os.getcwd', return_value=temp_dir):
                result = calculate_pre_push_commit_range(push_details)
                assert result == f'{main_commit.hexsha}..{feature_commit.hexsha}'

    def test_calculate_range_for_new_branch_no_merge_base_fallback_to_all(self) -> None:
        """Test that when no merge base is found, it falls back to scanning all commits."""
        with temporary_git_repository() as (temp_dir, repo):
            # Create a single commit
            test_file = os.path.join(temp_dir, 'test.py')
            with open(test_file, 'w') as f:
                f.write("print('test')")

            repo.index.add(['test.py'])
            commit = repo.index.commit('Initial commit')

            # Test a new branch push with no default branch available
            push_details = f'refs/heads/orphan {commit.hexsha} refs/heads/orphan {consts.EMPTY_COMMIT_SHA}'

            # Create a mock repo with a git interface that always raises exceptions for merge_base
            mock_repo = Mock()
            mock_git = Mock()
            mock_git.merge_base.side_effect = Exception('No merge base found')
            mock_repo.git = mock_git

            with (
                patch('os.getcwd', return_value=temp_dir),
                patch('cycode.cli.files_collector.commit_range_documents.git_proxy.get_repo', return_value=mock_repo),
            ):
                result = calculate_pre_push_commit_range(push_details)
                # Should fallback to --all when no merge base is found
                assert result == '--all'

    def test_calculate_range_with_origin_main_as_merge_base(self) -> None:
        """Test calculating commit range using origin/main as merge base."""
        with temporary_git_repository() as (temp_dir, repo):
            # Create the main branch with commits
            main_file = os.path.join(temp_dir, 'main.py')
            with open(main_file, 'w') as f:
                f.write("print('main')")

            repo.index.add(['main.py'])
            main_commit = repo.index.commit('Main commit')

            # Create origin/main reference (simulating a remote)
            repo.create_head('origin/main', main_commit)

            # Create feature branch from main
            feature_branch = repo.create_head('feature', main_commit)
            feature_branch.checkout()

            # Add feature commits
            feature_file = os.path.join(temp_dir, 'feature.py')
            with open(feature_file, 'w') as f:
                f.write("print('feature')")

            repo.index.add(['feature.py'])
            feature_commit = repo.index.commit('Feature commit')

            # Test new branch push
            push_details = f'refs/heads/feature {feature_commit.hexsha} refs/heads/feature {consts.EMPTY_COMMIT_SHA}'

            with patch('os.getcwd', return_value=temp_dir):
                result = calculate_pre_push_commit_range(push_details)
                assert result == f'{main_commit.hexsha}..{feature_commit.hexsha}'

    def test_calculate_range_with_environment_variable_override(self) -> None:
        """Test that environment variable override works for commit range calculation."""
        with temporary_git_repository() as (temp_dir, repo):
            # Create custom default branch
            custom_file = os.path.join(temp_dir, 'custom.py')
            with open(custom_file, 'w') as f:
                f.write("print('custom')")

            repo.index.add(['custom.py'])
            custom_commit = repo.index.commit('Custom branch commit')

            # Create a custom branch
            repo.create_head('custom-main', custom_commit)

            # Create a feature branch from custom
            feature_branch = repo.create_head('feature', custom_commit)
            feature_branch.checkout()

            # Add feature commits
            feature_file = os.path.join(temp_dir, 'feature.py')
            with open(feature_file, 'w') as f:
                f.write("print('feature')")

            repo.index.add(['feature.py'])
            feature_commit = repo.index.commit('Feature commit')

            # Test new branch push with custom default branch
            push_details = f'refs/heads/feature {feature_commit.hexsha} refs/heads/feature {consts.EMPTY_COMMIT_SHA}'

            with (
                patch('os.getcwd', return_value=temp_dir),
                patch.dict(os.environ, {consts.CYCODE_DEFAULT_BRANCH_ENV_VAR_NAME: 'custom-main'}),
            ):
                result = calculate_pre_push_commit_range(push_details)
                assert result == f'{custom_commit.hexsha}..{feature_commit.hexsha}'

    def test_calculate_range_with_git_symbolic_ref_detection(self) -> None:
        """Test commit range calculation with Git symbolic-ref detection."""
        with temporary_git_repository() as (temp_dir, repo):
            # Create develop branch and commits
            develop_file = os.path.join(temp_dir, 'develop.py')
            with open(develop_file, 'w') as f:
                f.write("print('develop')")

            repo.index.add(['develop.py'])
            develop_commit = repo.index.commit('Develop commit')

            # Create origin/develop reference
            repo.create_head('origin/develop', develop_commit)
            repo.create_head('develop', develop_commit)

            # Create a feature branch
            feature_branch = repo.create_head('feature', develop_commit)
            feature_branch.checkout()

            # Add feature commits
            feature_file = os.path.join(temp_dir, 'feature.py')
            with open(feature_file, 'w') as f:
                f.write("print('feature')")

            repo.index.add(['feature.py'])
            feature_commit = repo.index.commit('Feature commit')

            # Test a new branch push with mocked default branch detection
            push_details = f'refs/heads/feature {feature_commit.hexsha} refs/heads/feature {consts.EMPTY_COMMIT_SHA}'

            # # Mock the default branch detection to return origin/develop first
            with (
                patch('os.getcwd', return_value=temp_dir),
                patch(
                    'cycode.cli.files_collector.commit_range_documents._get_default_branches_for_merge_base'
                ) as mock_get_branches,
            ):
                mock_get_branches.return_value = [
                    'origin/develop',
                    'develop',
                    'origin/main',
                    'main',
                    'origin/master',
                    'master',
                ]
                with patch('cycode.cli.files_collector.commit_range_documents.git_proxy.get_repo', return_value=repo):
                    result = calculate_pre_push_commit_range(push_details)
                    assert result == f'{develop_commit.hexsha}..{feature_commit.hexsha}'

    def test_calculate_range_with_origin_master_as_merge_base(self) -> None:
        """Test calculating commit range using origin/master as a merge base."""
        with temporary_git_repository() as (temp_dir, repo):
            # Create a main branch with commits
            master_file = os.path.join(temp_dir, 'master.py')
            with open(master_file, 'w') as f:
                f.write("print('master')")

            repo.index.add(['master.py'])
            master_commit = repo.index.commit('Master commit')

            # Create origin/master (master branch already exists by default)
            repo.create_head('origin/master', master_commit)

            # Create a feature branch
            feature_branch = repo.create_head('feature', master_commit)
            feature_branch.checkout()

            # Add feature commits
            feature_file = os.path.join(temp_dir, 'feature.py')
            with open(feature_file, 'w') as f:
                f.write("print('feature')")

            repo.index.add(['feature.py'])
            feature_commit = repo.index.commit('Feature commit')

            # Test new branch push
            push_details = f'refs/heads/feature {feature_commit.hexsha} refs/heads/feature {consts.EMPTY_COMMIT_SHA}'

            with patch('os.getcwd', return_value=temp_dir):
                result = calculate_pre_push_commit_range(push_details)
                assert result == f'{master_commit.hexsha}..{feature_commit.hexsha}'

    def test_calculate_range_exception_handling_fallback_to_all(self) -> None:
        """Test that exceptions during Git repository access fall back to --all."""
        push_details = f'refs/heads/feature 1234567890abcdef refs/heads/feature {consts.EMPTY_COMMIT_SHA}'

        # Mock git_proxy.get_repo to raise an exception and capture the exception handling
        with patch('cycode.cli.files_collector.commit_range_documents.git_proxy.get_repo') as mock_get_repo:
            mock_get_repo.side_effect = Exception('Test exception')
            result = calculate_pre_push_commit_range(push_details)
            assert result == '--all'

    def test_calculate_range_parsing_push_details(self) -> None:
        """Test that push details are correctly parsed into components."""
        # Test with standard format
        push_details = 'refs/heads/feature abc123def456 refs/heads/feature 789xyz456abc'

        result = calculate_pre_push_commit_range(push_details)
        assert result == '789xyz456abc..abc123def456'

    def test_calculate_range_with_new_tag_push_returns_none(self) -> None:
        """Test that pushing a new tag returns None (no scanning needed)."""
        push_details = f'refs/tags/v1.0.0 1234567890abcdef refs/tags/v1.0.0 {consts.EMPTY_COMMIT_SHA}'
        result = calculate_pre_push_commit_range(push_details)
        assert result is None

    def test_calculate_range_with_tag_deletion_returns_none(self) -> None:
        """Test that deleting a tag returns None (no scanning needed)."""
        push_details = f'refs/tags/v1.0.0 {consts.EMPTY_COMMIT_SHA} refs/tags/v1.0.0 1234567890abcdef'
        result = calculate_pre_push_commit_range(push_details)
        assert result is None

    def test_calculate_range_with_tag_update_returns_none(self) -> None:
        """Test that updating a tag returns None (no scanning needed)."""
        push_details = 'refs/tags/v1.0.0 1234567890abcdef refs/tags/v1.0.0 0987654321fedcba'
        result = calculate_pre_push_commit_range(push_details)
        assert result is None


class TestGetPreCommitFrameworkPushRange:
    """Test the push range resolution from the env vars the pre-commit framework passes to pre-push hooks."""

    @pytest.fixture(autouse=True)
    def _clean_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for env_var_name in (
            consts.PRE_COMMIT_FROM_REF_ENV_VAR_NAME,
            consts.PRE_COMMIT_TO_REF_ENV_VAR_NAME,
            consts.PRE_COMMIT_REMOTE_BRANCH_ENV_VAR_NAME,
        ):
            monkeypatch.delenv(env_var_name, raising=False)

    def test_returns_range_from_refs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(consts.PRE_COMMIT_FROM_REF_ENV_VAR_NAME, DUMMY_SHA_A)
        monkeypatch.setenv(consts.PRE_COMMIT_TO_REF_ENV_VAR_NAME, DUMMY_SHA_B)
        monkeypatch.setenv(consts.PRE_COMMIT_REMOTE_BRANCH_ENV_VAR_NAME, 'refs/heads/main')

        assert get_pre_commit_framework_push_range() == f'{DUMMY_SHA_A}..{DUMMY_SHA_B}'

    def test_returns_all_commits_when_only_branches_are_set(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(consts.PRE_COMMIT_REMOTE_BRANCH_ENV_VAR_NAME, 'refs/heads/main')

        assert get_pre_commit_framework_push_range() == consts.COMMIT_RANGE_ALL_COMMITS

    def test_returns_none_without_env_vars(self) -> None:
        assert get_pre_commit_framework_push_range() is None


class TestPrePushHookIntegration:
    """Integration tests for pre-push hook functionality."""

    def test_simulate_pre_push_hook_input_format(self) -> None:
        """Test that our parsing handles the actual format Git sends to pre-push hooks."""
        # Simulate the exact format Git sends to pre-push hooks
        test_cases = [
            # Standard branch push
            'refs/heads/main 67890abcdef12345 refs/heads/main 12345abcdef67890',
            # New branch push
            f'refs/heads/feature 67890abcdef12345 refs/heads/feature {consts.EMPTY_COMMIT_SHA}',
            # Branch deletion
            f'refs/heads/old-feature {consts.EMPTY_COMMIT_SHA} refs/heads/old-feature 12345abcdef67890',
            # Tag push
            f'refs/tags/v1.0.0 67890abcdef12345 refs/tags/v1.0.0 {consts.EMPTY_COMMIT_SHA}',
        ]

        for push_input in test_cases:
            with patch('sys.stdin', StringIO(push_input)):
                parsed = parse_pre_push_input()
                assert parsed == push_input

                # Test that we can calculate the commit range for each case
                commit_range = calculate_pre_push_commit_range(parsed)

                if push_input.startswith('refs/tags/'):
                    # Tag pushes - should return None (no scanning needed)
                    assert commit_range is None
                elif consts.EMPTY_COMMIT_SHA in push_input:
                    if push_input.split()[1] == consts.EMPTY_COMMIT_SHA:
                        # Branch deletion - should return None
                        assert commit_range is None
                    else:
                        # New branch - should return a range or --all
                        assert commit_range is not None
                else:
                    # Regular update - should return proper range
                    parts = push_input.split()
                    expected_range = f'{parts[3]}..{parts[1]}'
                    assert commit_range == expected_range


class TestParseCommitRange:
    """Tests to validate unified parse_commit_range behavior matches git semantics."""

    def _make_linear_history(self, repo: Repo, base_dir: str) -> tuple[str, str, str]:
        """Create three linear commits A -> B -> C and return their SHAs."""
        a_file = os.path.join(base_dir, 'a.txt')
        with open(a_file, 'w') as f:
            f.write('A')
        repo.index.add(['a.txt'])
        a = repo.index.commit('A')

        with open(a_file, 'a') as f:
            f.write('B')
        repo.index.add(['a.txt'])
        b = repo.index.commit('B')

        with open(a_file, 'a') as f:
            f.write('C')
        repo.index.add(['a.txt'])
        c = repo.index.commit('C')

        return a.hexsha, b.hexsha, c.hexsha

    def test_two_dot_linear_history(self) -> None:
        """For 'A..C', expect (A,C) in linear history."""
        with temporary_git_repository() as (temp_dir, repo):
            a, _b, c = self._make_linear_history(repo, temp_dir)

            parsed_from, parsed_to, separator = parse_commit_range(f'{a}..{c}', temp_dir)
            assert (parsed_from, parsed_to, separator) == (a, c, '..')

    def test_three_dot_linear_history(self) -> None:
        """For 'A...C' in linear history, expect (A,C)."""
        with temporary_git_repository() as (temp_dir, repo):
            a, _b, c = self._make_linear_history(repo, temp_dir)

            parsed_from, parsed_to, separator = parse_commit_range(f'{a}...{c}', temp_dir)
            assert (parsed_from, parsed_to, separator) == (a, c, '...')

    def test_open_right_linear_history(self) -> None:
        """For 'A..', expect (A,HEAD=C)."""
        with temporary_git_repository() as (temp_dir, repo):
            a, _b, c = self._make_linear_history(repo, temp_dir)

            parsed_from, parsed_to, separator = parse_commit_range(f'{a}..', temp_dir)
            assert (parsed_from, parsed_to, separator) == (a, c, '..')

    def test_open_left_linear_history(self) -> None:
        """For '..C' where HEAD==C, expect (HEAD=C,C)."""
        with temporary_git_repository() as (temp_dir, repo):
            _a, _b, c = self._make_linear_history(repo, temp_dir)

            parsed_from, parsed_to, separator = parse_commit_range(f'..{c}', temp_dir)
            assert (parsed_from, parsed_to, separator) == (c, c, '..')

    def test_single_commit_spec(self) -> None:
        """For 'A', expect (A,HEAD=C)."""
        with temporary_git_repository() as (temp_dir, repo):
            a, _b, c = self._make_linear_history(repo, temp_dir)

            parsed_from, parsed_to, separator = parse_commit_range(a, temp_dir)
            assert (parsed_from, parsed_to, separator) == (a, c, '..')

    def test_parse_all_for_empty_remote_scenario(self) -> None:
        """Test that '--all' is parsed correctly for empty remote repository.
        This repository has one commit locally.
        """
        with temporary_git_repository() as (temp_dir, repo):
            # Create a local commit (simulating first commit to empty remote)
            test_file = os.path.join(temp_dir, 'test.py')
            with open(test_file, 'w') as f:
                f.write("print('test')")

            repo.index.add(['test.py'])
            commit = repo.index.commit('Initial commit')

            # Test that '--all' (returned by calculate_pre_push_commit_range for empty remote)
            # can be parsed to a valid commit range
            parsed_from, parsed_to, separator = parse_commit_range('--all', temp_dir)

            # Should return first commit to HEAD (which is the only commit in this case)
            assert parsed_from == commit.hexsha
            assert parsed_to == commit.hexsha
            assert separator == '..'

    def test_parse_all_for_empty_remote_scenario_with_two_commits(self) -> None:
        """Test that '--all' is parsed correctly for empty remote repository.
        This repository has two commits locally.
        """
        with temporary_git_repository() as (temp_dir, repo):
            # Create first commit
            test_file = os.path.join(temp_dir, 'test.py')
            with open(test_file, 'w') as f:
                f.write("print('test')")

            repo.index.add(['test.py'])
            commit1 = repo.index.commit('First commit')

            # Create second commit
            test_file2 = os.path.join(temp_dir, 'test2.py')
            with open(test_file2, 'w') as f:
                f.write("print('test2')")

            repo.index.add(['test2.py'])
            commit2 = repo.index.commit('Second commit')

            # Test that '--all' returns first commit to HEAD (second commit)
            parsed_from, parsed_to, separator = parse_commit_range('--all', temp_dir)

            # Should return first commit to HEAD (second commit)
            assert parsed_from == commit1.hexsha  # First commit
            assert parsed_to == commit2.hexsha  # HEAD (second commit)
            assert separator == '..'

    def test_parse_all_with_empty_repository_returns_none(self) -> None:
        """Test that '--all' returns None when repository has no commits."""
        with temporary_git_repository() as (temp_dir, _repo):
            # Empty repository with no commits
            parsed_from, parsed_to, separator = parse_commit_range('--all', temp_dir)
            # Should return None, None, None when HEAD doesn't exist
            assert parsed_from is None
            assert parsed_to is None
            assert separator is None


class TestParsePreReceiveInput:
    """Test the parse_pre_receive_input function with various pre-receive hook input scenarios."""

    def test_parse_single_update_input(self) -> None:
        """Test parsing a single branch update input."""
        pre_receive_input = f'{DUMMY_SHA_1} {DUMMY_SHA_2} refs/heads/main'

        with patch('sys.stdin', StringIO(pre_receive_input)):
            result = parse_pre_receive_input()
            assert result == pre_receive_input

    def test_parse_multiple_update_input_returns_first_line(self) -> None:
        """Test parsing multiple branch updates returns only the first line."""
        pre_receive_input = f"""{DUMMY_SHA_0} {DUMMY_SHA_A} refs/heads/main
{DUMMY_SHA_B} {DUMMY_SHA_C} refs/heads/feature"""

        with patch('sys.stdin', StringIO(pre_receive_input)):
            result = parse_pre_receive_input()
            assert result == f'{DUMMY_SHA_0} {DUMMY_SHA_A} refs/heads/main'

    def test_parse_empty_input_raises_error(self) -> None:
        """Test that empty input raises ValueError."""
        match = 'Pre receive input was not found'
        with patch('sys.stdin', StringIO('')), pytest.raises(ValueError, match=match):
            parse_pre_receive_input()


class TestCalculatePreReceiveCommitRange:
    """Test the calculate_pre_receive_commit_range function with representative scenarios."""

    def test_branch_deletion_returns_none(self) -> None:
        """When end commit is all zeros (deletion), no scan is needed."""
        update_details = f'{DUMMY_SHA_A} {consts.EMPTY_COMMIT_SHA} refs/heads/feature'
        assert calculate_pre_receive_commit_range(os.getcwd(), update_details) is None

    def test_no_new_commits_returns_none(self) -> None:
        """When there are no commits not in remote, return None."""
        with tempfile.TemporaryDirectory() as server_dir:
            server_repo = Repo.init(server_dir, bare=True)
            try:
                with tempfile.TemporaryDirectory() as work_dir:
                    work_repo = Repo.init(work_dir, b='main')
                    try:
                        # Create a single commit and push it to the server as main (end commit is already on a ref)
                        test_file = os.path.join(work_dir, 'file.txt')
                        with open(test_file, 'w') as f:
                            f.write('base')
                        work_repo.index.add(['file.txt'])
                        end_commit = work_repo.index.commit('initial')

                        work_repo.create_remote('origin', server_dir)
                        work_repo.remotes.origin.push('main:main')

                        update_details = f'{DUMMY_SHA_A} {end_commit.hexsha} refs/heads/main'
                        assert calculate_pre_receive_commit_range(server_dir, update_details) is None
                    finally:
                        work_repo.close()
            finally:
                server_repo.close()

    def test_returns_triple_dot_range_from_oldest_unupdated(self) -> None:
        """Returns '<oldest>~1...<end>' when there are new commits to scan."""
        with tempfile.TemporaryDirectory() as server_dir:
            server_repo = Repo.init(server_dir, bare=True)
            try:
                with tempfile.TemporaryDirectory() as work_dir:
                    work_repo = Repo.init(work_dir, b='main')
                    try:
                        # Create commit A and push it to server as main (server has A on a ref)
                        a_path = os.path.join(work_dir, 'a.txt')
                        with open(a_path, 'w') as f:
                            f.write('A')
                        work_repo.index.add(['a.txt'])
                        work_repo.index.commit('A')

                        work_repo.create_remote('origin', server_dir)
                        work_repo.remotes.origin.push('main:main')

                        # Create commits B and C locally (not yet on server ref)
                        b_path = os.path.join(work_dir, 'b.txt')
                        with open(b_path, 'w') as f:
                            f.write('B')
                        work_repo.index.add(['b.txt'])
                        b_commit = work_repo.index.commit('B')

                        c_path = os.path.join(work_dir, 'c.txt')
                        with open(c_path, 'w') as f:
                            f.write('C')
                        work_repo.index.add(['c.txt'])
                        end_commit = work_repo.index.commit('C')

                        # Push the objects to a temporary ref and then delete that ref on server,
                        # so the objects exist but are not reachable from any ref.
                        work_repo.remotes.origin.push(f'{end_commit.hexsha}:refs/tmp/hold')
                        Repo(server_dir).git.update_ref('-d', 'refs/tmp/hold')

                        update_details = f'{DUMMY_SHA_A} {end_commit.hexsha} refs/heads/main'
                        result = calculate_pre_receive_commit_range(server_dir, update_details)
                        assert result == f'{b_commit.hexsha}~1...{end_commit.hexsha}'
                    finally:
                        work_repo.close()
            finally:
                server_repo.close()

    def test_initial_oldest_commit_without_parent_returns_single_commit_range(self) -> None:
        """If oldest commit has no parent, avoid '~1' and scan from end commit only."""
        with tempfile.TemporaryDirectory() as server_dir:
            server_repo = Repo.init(server_dir, bare=True)
            try:
                with tempfile.TemporaryDirectory() as work_dir:
                    work_repo = Repo.init(work_dir, b='main')
                    try:
                        # Create a single root commit locally
                        p = os.path.join(work_dir, 'root.txt')
                        with open(p, 'w') as f:
                            f.write('root')
                        work_repo.index.add(['root.txt'])
                        end_commit = work_repo.index.commit('root')

                        work_repo.create_remote('origin', server_dir)
                        # Push objects to a temporary ref and delete it so server has objects but no refs
                        work_repo.remotes.origin.push(f'{end_commit.hexsha}:refs/tmp/hold')
                        Repo(server_dir).git.update_ref('-d', 'refs/tmp/hold')

                        update_details = f'{DUMMY_SHA_A} {end_commit.hexsha} refs/heads/main'
                        result = calculate_pre_receive_commit_range(server_dir, update_details)
                        assert result == end_commit.hexsha
                    finally:
                        work_repo.close()
            finally:
                server_repo.close()

    def test_initial_oldest_commit_without_parent_with_two_commits_returns_single_commit_range(self) -> None:
        """If there are two new commits and the oldest has no parent, avoid '~1' and scan from end commit only."""
        with tempfile.TemporaryDirectory() as server_dir:
            server_repo = Repo.init(server_dir, bare=True)
            try:
                with tempfile.TemporaryDirectory() as work_dir:
                    work_repo = Repo.init(work_dir, b='main')
                    try:
                        # Create two commits locally: oldest has no parent, second on top
                        a_path = os.path.join(work_dir, 'a.txt')
                        with open(a_path, 'w') as f:
                            f.write('A')
                        work_repo.index.add(['a.txt'])
                        work_repo.index.commit('A')

                        d_path = os.path.join(work_dir, 'd.txt')
                        with open(d_path, 'w') as f:
                            f.write('D')
                        work_repo.index.add(['d.txt'])
                        end_commit = work_repo.index.commit('D')

                        work_repo.create_remote('origin', server_dir)
                        # Push objects to a temporary ref and delete it so server has objects but no refs
                        work_repo.remotes.origin.push(f'{end_commit.hexsha}:refs/tmp/hold')
                        Repo(server_dir).git.update_ref('-d', 'refs/tmp/hold')

                        update_details = f'{consts.EMPTY_COMMIT_SHA} {end_commit.hexsha} refs/heads/main'
                        result = calculate_pre_receive_commit_range(server_dir, update_details)
                        assert result == end_commit.hexsha
                    finally:
                        work_repo.close()
            finally:
                server_repo.close()


class TestCollectCommitRangeDiffDocuments:
    """Test the collect_commit_range_diff_documents function with various commit range formats."""

    def test_collect_with_various_commit_range_formats(self) -> None:
        """Test that different commit range formats are normalized and work correctly."""
        with temporary_git_repository() as (temp_dir, repo):
            # Create three commits
            a_file = os.path.join(temp_dir, 'a.txt')
            with open(a_file, 'w') as f:
                f.write('A')
            repo.index.add(['a.txt'])
            a_commit = repo.index.commit('A')

            with open(a_file, 'a') as f:
                f.write('B')
            repo.index.add(['a.txt'])
            b_commit = repo.index.commit('B')

            with open(a_file, 'a') as f:
                f.write('C')
            repo.index.add(['a.txt'])
            c_commit = repo.index.commit('C')

            # Create mock context
            mock_ctx = Mock()
            mock_progress_bar = Mock()
            mock_progress_bar.set_section_length = Mock()
            mock_progress_bar.update = Mock()
            mock_ctx.obj = {'progress_bar': mock_progress_bar}

            # Test two-dot range - should collect documents from commits B and C (2 commits, 2 documents)
            commit_range = f'{a_commit.hexsha}..{c_commit.hexsha}'
            documents = collect_commit_range_diff_documents(mock_ctx, temp_dir, commit_range)
            assert len(documents) == 2, f'Expected 2 documents from range A..C, got {len(documents)}'
            commit_ids_in_documents = {doc.unique_id for doc in documents if doc.unique_id}
            assert b_commit.hexsha in commit_ids_in_documents
            assert c_commit.hexsha in commit_ids_in_documents

            # Test three-dot range - should collect documents from commits B and C (2 commits, 2 documents)
            commit_range = f'{a_commit.hexsha}...{c_commit.hexsha}'
            documents = collect_commit_range_diff_documents(mock_ctx, temp_dir, commit_range)
            assert len(documents) == 2, f'Expected 2 documents from range A...C, got {len(documents)}'

            # Test parent notation with three-dot - should collect document from commit C (1 commit, 1 document)
            commit_range = f'{c_commit.hexsha}~1...{c_commit.hexsha}'
            documents = collect_commit_range_diff_documents(mock_ctx, temp_dir, commit_range)
            assert len(documents) == 1, f'Expected 1 document from range C~1...C, got {len(documents)}'
            assert documents[0].unique_id == c_commit.hexsha

            # Test single commit spec - should be interpreted as A..HEAD (commits B and C, 2 documents)
            commit_range = a_commit.hexsha
            documents = collect_commit_range_diff_documents(mock_ctx, temp_dir, commit_range)
            assert len(documents) == 2, f'Expected 2 documents from single commit A, got {len(documents)}'

    def test_collect_all_commits_includes_root_commit(self) -> None:
        """Test that '--all' (a push to an empty remote) collects the root commit too."""
        with temporary_git_repository() as (temp_dir, repo):
            with open(os.path.join(temp_dir, 'creds.txt'), 'w') as f:
                f.write('secret')
            repo.index.add(['creds.txt'])
            root_commit = repo.index.commit('root')

            mock_ctx = Mock()
            mock_ctx.obj = {'progress_bar': Mock()}

            documents = collect_commit_range_diff_documents(mock_ctx, temp_dir, consts.COMMIT_RANGE_ALL_COMMITS)
            assert [doc.unique_id for doc in documents] == [root_commit.hexsha]
            # the root commit's files must be reported as added, otherwise their secrets are dropped as removed
            assert '+secret' in documents[0].content
            assert '-secret' not in documents[0].content

    def test_collect_reports_added_lines_for_child_commit(self) -> None:
        with temporary_git_repository() as (temp_dir, repo):
            with open(os.path.join(temp_dir, 'a.txt'), 'w') as f:
                f.write('root')
            repo.index.add(['a.txt'])
            root_commit = repo.index.commit('root')

            with open(os.path.join(temp_dir, 'creds.txt'), 'w') as f:
                f.write('secret')
            repo.index.add(['creds.txt'])
            repo.index.commit('child')

            mock_ctx = Mock()
            mock_ctx.obj = {'progress_bar': Mock()}

            documents = collect_commit_range_diff_documents(mock_ctx, temp_dir, f'{root_commit.hexsha}..HEAD')
            assert len(documents) == 1
            assert '+secret' in documents[0].content


class TestGetPreCommitModifiedDocuments:
    """Test get_pre_commit_modified_documents across its (base_ref, include_unstaged) combinations."""

    @staticmethod
    def _mock_progress_bar() -> Mock:
        mock_progress_bar = Mock()
        mock_progress_bar.set_section_length = Mock()
        mock_progress_bar.update = Mock()
        return mock_progress_bar

    def test_symlink_outside_of_repository_is_not_read(self, tmp_path: Path) -> None:
        outside_file = tmp_path / 'outside.py'
        outside_file.write_text('outside')

        with temporary_git_repository() as (temp_dir, repo):
            try:
                os.symlink(outside_file, os.path.join(temp_dir, 'link.py'))
            except OSError:
                pytest.skip('Symlinks are not supported on this machine')
            with open(os.path.join(temp_dir, 'app.py'), 'w') as f:
                f.write('in-repo')
            repo.git.add(['link.py', 'app.py'])

            _, working_copy_documents, _ = get_pre_commit_modified_documents(
                progress_bar=self._mock_progress_bar(), progress_bar_section='prepare', repo_path=temp_dir
            )

        assert [document.content for document in working_copy_documents] == ['in-repo']

    def test_default_call_matches_default_arguments(self) -> None:
        """Regression-critical: calling with no base_ref/include_unstaged/paths at all (the exact
        pre-commit hook invocation) must behave identically to passing the documented defaults.
        """
        with temporary_git_repository() as (temp_dir, repo):
            file_path = os.path.join(temp_dir, 'tracked.txt')
            with open(file_path, 'w') as f:
                f.write('line1\n')
            repo.index.add(['tracked.txt'])
            repo.index.commit('initial')

            with open(file_path, 'a') as f:
                f.write('staged\n')
            repo.index.add(['tracked.txt'])

            no_args_result = get_pre_commit_modified_documents(
                progress_bar=self._mock_progress_bar(),
                progress_bar_section='prepare',
                repo_path=temp_dir,
            )
            explicit_defaults_result = get_pre_commit_modified_documents(
                progress_bar=self._mock_progress_bar(),
                progress_bar_section='prepare',
                repo_path=temp_dir,
                base_ref='HEAD',
                include_unstaged=False,
                paths=None,
            )

            no_args_contents = [(d.path, d.content, d.is_git_diff_format) for docs in no_args_result for d in docs]
            explicit_contents = [
                (d.path, d.content, d.is_git_diff_format) for docs in explicit_defaults_result for d in docs
            ]
            assert no_args_contents == explicit_contents

    def test_default_staged_only_ignores_unstaged_changes(self) -> None:
        """The default (include_unstaged=False) diff/patch channel must only ever reflect staged
        content, matching today's pre-commit hook behavior exactly -- an unstaged edit on top must
        not leak into `diff_docs`. `work_docs` always reflects the live on-disk file regardless of
        staging state (true both before and after this change -- it's a plain file read, with no
        awareness of the index), so it legitimately includes the unstaged line too.

        Files are written with newline='' so the on-disk (and therefore committed) content is
        exactly the LF bytes given, regardless of platform -- otherwise Python's default text-mode
        write translates '\\n' to the OS line ending, and on Windows the resulting CRLF blob makes
        the `from_docs[0].content == 'line1\\n'` assertion below fail with a trailing '\\r'.
        """
        with temporary_git_repository() as (temp_dir, repo):
            file_path = os.path.join(temp_dir, 'tracked.txt')
            with open(file_path, 'w', newline='') as f:
                f.write('line1\n')
            repo.index.add(['tracked.txt'])
            repo.index.commit('initial')

            with open(file_path, 'a', newline='') as f:
                f.write('staged\n')
            repo.index.add(['tracked.txt'])

            with open(file_path, 'a', newline='') as f:
                f.write('unstaged\n')

            from_docs, work_docs, diff_docs = get_pre_commit_modified_documents(
                progress_bar=self._mock_progress_bar(),
                progress_bar_section='prepare',
                repo_path=temp_dir,
            )

            assert len(from_docs) == 1
            assert from_docs[0].content == 'line1\n'

            assert len(work_docs) == 1
            assert work_docs[0].content == 'line1\nstaged\nunstaged\n'

            assert len(diff_docs) == 1
            assert diff_docs[0].is_git_diff_format is True
            assert '+staged' in diff_docs[0].content
            assert '+unstaged' not in diff_docs[0].content

    def test_include_unstaged_combines_staged_and_unstaged_changes(self) -> None:
        """A tracked file with both a staged and an unstaged edit should appear as a single diff/document
        once include_unstaged=True. Files use newline='' -- see the comment in
        test_default_staged_only_ignores_unstaged_changes for why.
        """
        with temporary_git_repository() as (temp_dir, repo):
            file_path = os.path.join(temp_dir, 'tracked.txt')
            with open(file_path, 'w', newline='') as f:
                f.write('line1\n')
            repo.index.add(['tracked.txt'])
            repo.index.commit('initial')

            with open(file_path, 'a', newline='') as f:
                f.write('staged\n')
            repo.index.add(['tracked.txt'])

            with open(file_path, 'a', newline='') as f:
                f.write('unstaged\n')

            from_docs, work_docs, diff_docs = get_pre_commit_modified_documents(
                progress_bar=self._mock_progress_bar(),
                progress_bar_section='prepare',
                repo_path=temp_dir,
                include_unstaged=True,
            )

            assert len(from_docs) == 1
            assert from_docs[0].content == 'line1\n'

            assert len(work_docs) == 1
            assert work_docs[0].content == 'line1\nstaged\nunstaged\n'

            assert len(diff_docs) == 1
            assert diff_docs[0].is_git_diff_format is True
            assert '+staged' in diff_docs[0].content
            assert '+unstaged' in diff_docs[0].content

    def test_scopes_to_requested_paths(self) -> None:
        """Only files under the requested paths should be collected."""
        with temporary_git_repository() as (temp_dir, repo):
            os.makedirs(os.path.join(temp_dir, 'sub'))

            included_path = os.path.join(temp_dir, 'sub', 'app.py')
            excluded_path = os.path.join(temp_dir, 'excluded.py')
            with open(included_path, 'w') as f:
                f.write("print('old')\n")
            with open(excluded_path, 'w') as f:
                f.write("print('old')\n")
            repo.index.add(['sub/app.py', 'excluded.py'])
            repo.index.commit('initial')

            with open(included_path, 'a') as f:
                f.write("print('new')\n")
            with open(excluded_path, 'a') as f:
                f.write("print('new')\n")
            repo.index.add(['sub/app.py', 'excluded.py'])

            _from_docs, work_docs, diff_docs = get_pre_commit_modified_documents(
                progress_bar=self._mock_progress_bar(),
                progress_bar_section='prepare',
                repo_path=temp_dir,
                paths=[os.path.join(temp_dir, 'sub')],
            )

            diff_paths = {doc.path for doc in diff_docs}
            work_paths = {doc.path for doc in work_docs}

            assert diff_paths == {get_path_by_os(included_path)}
            assert work_paths == {get_path_by_os(included_path)}

    def test_include_unstaged_uses_explicit_base_ref_not_just_head(self) -> None:
        """Diffing against an older ref should show changes made since that ref, not just since HEAD."""
        with temporary_git_repository() as (temp_dir, repo):
            file_path = os.path.join(temp_dir, 'tracked.txt')
            with open(file_path, 'w') as f:
                f.write('A\n')
            repo.index.add(['tracked.txt'])
            first_commit = repo.index.commit('A')

            with open(file_path, 'a') as f:
                f.write('B\n')
            repo.index.add(['tracked.txt'])
            repo.index.commit('B')

            with open(file_path, 'a') as f:
                f.write('unstaged-C\n')

            _from_docs, _work_docs, diff_docs = get_pre_commit_modified_documents(
                progress_bar=self._mock_progress_bar(),
                progress_bar_section='prepare',
                repo_path=temp_dir,
                base_ref=first_commit.hexsha,
                include_unstaged=True,
            )

            assert len(diff_docs) == 1
            assert '+B' in diff_docs[0].content
            assert '+unstaged-C' in diff_docs[0].content

    def test_staged_only_against_non_head_base_ref_shows_correct_diff_direction(self) -> None:
        """The new combination: staged-only (include_unstaged=False) diffed against an older ref.

        Verifies GitPython's Diffable.diff() defaulting `other` to the index produces the same,
        correctly-directed patch as `git diff --cached <base_ref>` -- this is the one code path
        with no prior coverage (see plan: verified manually against raw git before implementing).
        """
        with temporary_git_repository() as (temp_dir, repo):
            file_path = os.path.join(temp_dir, 'tracked.txt')
            with open(file_path, 'w') as f:
                f.write('A\n')
            repo.index.add(['tracked.txt'])
            first_commit = repo.index.commit('A')

            with open(file_path, 'a') as f:
                f.write('B\n')
            repo.index.add(['tracked.txt'])
            repo.index.commit('B')

            with open(file_path, 'a') as f:
                f.write('staged-C\n')
            repo.index.add(['tracked.txt'])

            with open(file_path, 'a') as f:
                f.write('unstaged-D\n')

            _from_docs, _work_docs, diff_docs = get_pre_commit_modified_documents(
                progress_bar=self._mock_progress_bar(),
                progress_bar_section='prepare',
                repo_path=temp_dir,
                base_ref=first_commit.hexsha,
                include_unstaged=False,
            )

            assert len(diff_docs) == 1
            assert diff_docs[0].content.count('+B') == 1
            assert diff_docs[0].content.count('+staged-C') == 1
            assert 'unstaged-D' not in diff_docs[0].content
            # every changed line must be an addition, never a removal, for this pure-append history
            assert '-A' not in diff_docs[0].content
            assert '-B' not in diff_docs[0].content

    def test_empty_repository_falls_back_to_empty_tree(self) -> None:
        """A repository with zero commits should treat all staged content as new, not error out."""
        with temporary_git_repository() as (temp_dir, repo):
            file_path = os.path.join(temp_dir, 'new_file.txt')
            with open(file_path, 'w') as f:
                f.write('brand-new-content\n')
            repo.index.add(['new_file.txt'])

            from_docs, work_docs, diff_docs = get_pre_commit_modified_documents(
                progress_bar=self._mock_progress_bar(),
                progress_bar_section='prepare',
                repo_path=temp_dir,
            )

            assert from_docs == []
            assert len(work_docs) == 1
            assert work_docs[0].content == 'brand-new-content\n'
            assert len(diff_docs) == 1
            assert '+brand-new-content' in diff_docs[0].content
