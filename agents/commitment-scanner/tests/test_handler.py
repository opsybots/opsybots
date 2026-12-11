# SPDX-License-Identifier: BUSL-1.1
from commitment_scanner.slack import _slack_config


def test_slack_config_shows_dollars():
    cfg = _slack_config()
    assert cfg.agent_id == "commitment-scanner"
    assert cfg.show_dollar_impact is True
    assert cfg.suppression_config_path == "_config/commitment-scanner/suppressions.json"
