#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rizin contributors
# SPDX-License-Identifier: LGPL-3.0-only
"""Check read-only diagnostics using only temporary client settings."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def verify(binary, root):
    config = root / 'client.json'
    missing = str(root / 'absent')
    plugin = root / 'invalid.so'
    plugin.write_bytes(b'not a library')
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()

    def doctor(expected, path=None, provider=None):
        env = os.environ.copy()
        env.pop('RZ_MCP_GHIDRA_PLUGIN', None)
        if provider:
            env['RZ_MCP_GHIDRA_PLUGIN'] = str(provider)
        cmd = [str(binary), '--doctor'] + ([str(path)] if path else [])
        before = config.read_bytes() if config.exists() else None
        result = subprocess.check_output(cmd, env=env, timeout=15)
        assert b'private-marker' not in result
        assert before == (config.read_bytes() if config.exists() else None)
        reply = json.loads(result)
        assert reply['build_id'] == digest and reply['client_registration'] == expected, reply
        assert reply['capabilities']['loader_callbacks']['imports'] == 'unknown'
        return reply['capabilities']['decompiler']['status']

    assert doctor('unknown') == 'not_configured'
    assert doctor('invalid_config_path', config, 'relative') == 'invalid_path'
    config.write_bytes(b'{}{}')
    assert doctor('invalid_config', config, missing) == 'missing_file'
    config.write_bytes(b'{"mcpServers":{}}')
    assert doctor('not_registered', config, plugin) == 'not_loaded'
    for command, args, expected in [
            (missing, [], 'missing_executable'), (str(plugin), [], 'path_mismatch'),
            ('rz-mcp', [], 'unsupported_launch'), (str(binary), ['--worker'], 'unsupported_launch'),
            (str(binary), [], 'path_match')]:
        entry = dict(command=command, args=args, env=dict(RZ_MCP_GHIDRA_PLUGIN='private-marker'))
        config.write_text(json.dumps(dict(mcpServers=dict(rizin=entry))))
        assert doctor(expected, config) == 'not_configured'


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        verify(Path(sys.argv[1]).absolute(), Path(directory))
