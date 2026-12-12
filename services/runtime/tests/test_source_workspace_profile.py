"""Profile generation when the installed launcher and the project are in different directories."""

from pathlib import Path

from runtime.agent_sandbox import AgentSandboxSpec, build_agent_profile


def _spec(tmp_path: Path, project: Path) -> AgentSandboxSpec:
    home = tmp_path / "home"
    install = home / "install"
    session = home / "state" / "sessions" / "test"
    return AgentSandboxSpec(
        home=home,
        repo_root=install,
        state_dir=home / "state",
        capsule=session / "workspace",
        managed_home=session / "agent",
        read_prefixes=[install / "services" / "runtime"],
        source_workspace=project,
    )


def test_linked_launcher_protects_the_external_project_and_installation(tmp_path: Path):
    project = Path("/Volumes/Work/Other Project")
    spec = _spec(tmp_path, project)
    profile = build_agent_profile(spec)

    for root in (project, spec.repo_root):
        assert f'(deny file-read* (subpath "{root}"))' in profile
        assert f'(deny file-write* (subpath "{root}"))' in profile
        assert f'(deny file-read* (subpath "{root}/.cna"))' in profile
    for session_dir in (spec.capsule, spec.managed_home):
        assert f'(allow file-read* (subpath "{session_dir}"))' in profile
        assert f'(allow file-write* (subpath "{session_dir}"))' in profile


def test_project_write_deny_follows_temp_grants(tmp_path: Path):
    project = Path("/private/tmp/local-project")
    profile = build_agent_profile(_spec(tmp_path, project))

    assert profile.index('(allow file-write* (subpath "/private/tmp"))') < profile.index(f'(deny file-write* (subpath "{project}"))')


def test_project_inside_an_install_prefix_retains_only_narrower_runtime_grants(tmp_path: Path):
    project = tmp_path / "home" / "tools" / "project"
    spec = _spec(tmp_path, project)
    runtime = project / ".venv"
    spec.read_prefixes += [runtime, project.parent, project]
    profile = build_agent_profile(spec)

    deny = profile.index(f'(deny file-read* (subpath "{project}"))')
    assert profile.index(f'(allow file-read* (subpath "{project.parent}"))') < deny
    assert f'(allow file-read* (subpath "{project}"))' not in profile
    assert profile.index(f'(allow file-read* (subpath "{runtime}"))') > deny


def test_same_project_has_one_rule_per_operation_and_keeps_the_mcp_relay(tmp_path: Path):
    project = tmp_path / "home" / "install"
    spec = _spec(tmp_path, project)
    profile = build_agent_profile(spec)

    assert profile.count(f'(deny file-write* (subpath "{project}"))') == 1
    deny = f'(deny file-read* (subpath "{project}"))'
    assert profile.count(deny) == 1
    assert profile.index(deny) < profile.index(f'(allow file-read* (subpath "{spec.read_prefixes[0]}"))')
