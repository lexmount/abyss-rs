.PHONY: test lint

test:
	cargo test --locked --workspace
	python3 -m unittest discover -s integrations/hermes -p 'test_*.py'

lint:
	cargo clippy --locked --workspace --all-targets -- -D warnings

.PHONY: test-agent-capture
test-agent-capture:
	python3 -m unittest discover -s scripts/tests -p 'test_agent_capture*.py'

.PHONY: test-sdks test-sdks-unit test-blackbox-sdks
test-sdks: test-sdks-unit test-blackbox-sdks

test-sdks-unit:
	cargo test --locked --package abyss-sdk
	npm --prefix sdks/typescript run format:check
	npm --prefix sdks/typescript run lint
	npm --prefix sdks/typescript test
	python3 -m ruff check sdks/python
	python3 -m ruff format --check sdks/python
	PYTHONPATH=sdks/python python3 -m unittest discover -s sdks/python/tests -p 'test_*.py'

test-blackbox-sdks:
	bash scripts/blackbox_sdk_real_broker.sh

.PHONY: test-blackbox-sdks-codex
test-blackbox-sdks-codex:
	cargo build --locked --package abyss-broker
	cargo test --locked --package abyss-sdk --test codex_inspection --no-run
	npm --prefix sdks/typescript run build
	python3 scripts/blackbox_sdk_codex.py $(SDK_CODEX_ARGS)

.PHONY: test-blackbox-codex-upload test-blackbox-usage-helpers
test-blackbox-codex-upload:
	bash scripts/blackbox_codex_usage_upload.sh

test-blackbox-usage-helpers:
	bash scripts/tests/test_blackbox_usage_helpers.sh

.PHONY: test-blackbox-claude-code-upload
test-blackbox-claude-code-upload:
	bash scripts/blackbox_claude_code_usage_upload.sh

.PHONY: test-blackbox-broker test-blackbox-broker-explicit
test-blackbox-broker: test-blackbox-broker-explicit

test-blackbox-broker-explicit:
	bash scripts/blackbox_abyss_broker_connect.sh

.PHONY: test-blackbox-broker-upstream
test-blackbox-broker-upstream:
	cargo build --locked --package abyss-broker
	python3 scripts/blackbox_abyss_broker_upstream.py
	python3 scripts/blackbox_abyss_broker_https_upstream.py
	python3 scripts/blackbox_abyss_broker_socks5_upstream.py
	python3 scripts/blackbox_chatgpt_web_activity.py
	python3 scripts/blackbox_cline_cli.py
	python3 scripts/blackbox_mimo_code.py
	python3 scripts/blackbox_muse_code.py
	python3 scripts/blackbox_pi.py
	python3 scripts/blackbox_qwen_code.py
	python3 scripts/blackbox_zcode_cli.py

.PHONY: test-netbird test-blackbox-netbird
test-netbird:
	bash go/abyss-netbird/build.sh test

test-blackbox-netbird:
	cargo build --locked -p abyss-broker
	bash go/abyss-netbird/build.sh lab "$${CARGO_TARGET_DIR:-target}/debug/abyss-netbird-lab"
	@set -e; for mode in "" --relay; do \
	  python3 scripts/blackbox_netbird.py --broker "$${CARGO_TARGET_DIR:-target}/debug/abyss-broker" \
	    --helper "$${CARGO_TARGET_DIR:-target}/debug/abyss-netbird-lab" $$mode; \
	done

.PHONY: test-blackbox-broker-wireguard
test-blackbox-broker-wireguard:
	cargo build --locked --package abyss-broker
	python3 scripts/blackbox_abyss_broker_wireguard.py

.PHONY: test-blackbox-macos-ne-redirect
test-blackbox-macos-ne-redirect:
	@test "$$(uname -s)" = Darwin || { echo "macOS is required for NE ingress"; exit 1; }
	cargo test --locked --all-features --package abyss-broker --test broker_cli_blackbox \
	  ne_redirect

.PHONY: test-blackbox-broker-transparent-upstream
test-blackbox-broker-transparent-upstream:
	cargo build --locked --package abyss-broker
	python3 scripts/blackbox_abyss_broker_transparent_upstream.py

.PHONY: test-blackbox-response-inspection
test-blackbox-response-inspection:
	cargo build --locked -p abyss-broker
	python3 scripts/blackbox_response_inspection.py

.PHONY: test-blackbox-request-blocking
test-blackbox-request-blocking:
	cargo build --locked --package abyss-broker
	python3 scripts/blackbox_request_blocking.py
	python3 scripts/blackbox_agent_parsing.py
	python3 scripts/blackbox_kiro_cli.py

.PHONY: test-blackbox-broker-config-api
test-blackbox-broker-config-api:
	bash scripts/blackbox_abyss_broker_config_api.sh

.PHONY: test-blackbox-macos-ca
test-blackbox-macos-ca:
	bash scripts/blackbox_macos_ca_management.sh

.PHONY: test-local test-local-contract test-blackbox-local test-install-cli
test-local: test-local-contract test-blackbox-local

test-local-contract:
	python3 scripts/tests/test_local_environment_contract.py
	$(MAKE) test-install-cli

test-install-cli:
	bash -n scripts/install-cli.sh
	sh -n scripts/install.sh
	python3 scripts/tests/test_install_cli.py
	python3 scripts/tests/test_release_installer.py
	python3 scripts/tests/test_release_artifacts.py
	python3 scripts/tests/test_release_query.py

test-blackbox-local:
	bash scripts/tests/blackbox_local_environment.sh

.PHONY: test-blackbox-request-modification
test-blackbox-request-modification:
	cargo build --locked --package abyss-broker
	python3 scripts/blackbox_request_modification.py

.PHONY: test-blackbox-mitm-redirect
test-blackbox-mitm-redirect:
	cargo build --locked --package abyss-broker
	python3 scripts/blackbox_mitm_redirect.py

.PHONY: test-blackbox-http2
test-blackbox-http2:
	cargo test --locked --package abyss-mitm transparent::tests::http2

.PHONY: test-blackbox-broker-tun
test-blackbox-broker-tun:
	bash scripts/blackbox_abyss_broker_tun.sh

.PHONY: test-blackbox-broker-tun-wireguard
test-blackbox-broker-tun-wireguard:
	python3 scripts/blackbox_abyss_broker_tun_wireguard.py
