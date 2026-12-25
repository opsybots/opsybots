# SPDX-License-Identifier: Apache-2.0
def test_drift_watcher_is_always_disabled_and_never_touches_bedrock():
    import inspect

    from drift_watcher import runner as runner_module

    src = inspect.getsource(runner_module)
    assert "inference.resolve" not in src, "drift-watcher must not gain a Bedrock dependency"
    assert 'llm_status="disabled"' in src
