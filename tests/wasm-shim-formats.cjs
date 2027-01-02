#!/usr/bin/env node
'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const scriptPath = path.join(__dirname, '..', 'deploy', 'patch-remnawave-xrust.sh');
const shSrc = fs.readFileSync(scriptPath, 'utf8');

// Extract the embedded Node.js patcher script between cat <<'NODE_EOF' and NODE_EOF
const heredocMatch = shSrc.match(/cat\s+<<'([A-Z0-9_]+)'[\r\n]+([\s\S]*?)[\r\n]+\1(?:\r?\n|$)/);
assert.ok(heredocMatch, 'Could not find embedded Node.js patcher heredoc in deploy/patch-remnawave-xrust.sh');
const nodePatcherSrc = heredocMatch[2];

// 1. Verify the full embedded Node.js patcher script parses cleanly
new vm.Script(nodePatcherSrc, { filename: 'patch-remnawave-xrust.node.js' });

// Extract WASM_SHIM by evaluating only the constants up to WASM_SHIM
const shimEndMarker = '\n// -----------------------------------------------------------------------------\n// 3. File operations';
const shimEndIdx = nodePatcherSrc.indexOf(shimEndMarker);
assert.ok(shimEndIdx !== -1, 'Could not find end of WASM_SHIM section');

const extractSrc = nodePatcherSrc.slice(0, shimEndIdx) + '\nmodule.exports = { WASM_SHIM };';
const extractSandbox = {
    require,
    module: { exports: {} },
    exports: {},
    process: { argv: ['node', 'patch', 'status', '/tmp'], env: {}, exit: () => {} },
    console,
};
vm.runInNewContext(extractSrc, extractSandbox, { filename: 'extract-wasm-shim.js' });
const wasmShim = extractSandbox.module.exports.WASM_SHIM;
assert.strictEqual(typeof wasmShim, 'string');
assert.ok(wasmShim.length > 1000, 'WASM_SHIM unexpectedly short');

// 2. Verify WASM_SHIM compiles and runs cleanly in a vm sandbox
new vm.Script(wasmShim, { filename: 'wasm_shim.js' });

let lastPassedToOrig = null;
const sandbox = {
    globalThis: null,
    console,
    setTimeout,
    clearTimeout,
};
sandbox.globalThis = sandbox;
sandbox.XrayParseConfig = function (rawJson) {
    lastPassedToOrig = JSON.parse(rawJson);
    return '';
};

vm.runInNewContext(wasmShim, sandbox, { filename: 'wasm_shim.js' });

assert.strictEqual(typeof sandbox.XrayParseConfig, 'function');
assert.strictEqual(typeof sandbox.__xrustReformatPastedConfig, 'function');

// 3. Test XrayParseConfig with JSON, TOML, and YAML (including xrust fields: finalmask & anytls)
{
    lastPassedToOrig = null;
    const jsonCfg = JSON.stringify({
        log: { loglevel: 'warning' },
        inbounds: [{
            tag: 'anytls-in',
            listen: '0.0.0.0',
            port: 443,
            protocol: 'anytls',
            settings: { users: [{ password: 'secret' }] },
        }],
        outbounds: [{ tag: 'direct', protocol: 'freedom', settings: {} }],
    });
    const res = sandbox.XrayParseConfig(jsonCfg);
    assert.strictEqual(res, '');
    assert.ok(lastPassedToOrig);
    assert.strictEqual(lastPassedToOrig.inbounds[0].protocol, 'socks', 'anytls inbound should be sanitized for stock WASM');
}

{
    lastPassedToOrig = null;
    const tomlCfg = [
        '# XRUST TOML config',
        '[log]',
        'loglevel = "warning"',
        '',
        '[[inbounds]]',
        'tag = "vless-in"',
        'listen = "0.0.0.0"',
        'port = 443',
        'protocol = "vless"',
        '[inbounds.streamSettings]',
        'network = "tcp"',
        '[inbounds.streamSettings.finalmask]',
        'tcp = [',
        '  { type = "noise", settings = { reset = 0 } }',
        ']',
        '',
        '[[outbounds]]',
        'tag = "anytls-out"',
        'protocol = "anytls"',
        '[outbounds.settings]',
        'address = "1.2.3.4"',
        'port = 443',
        'password = "secret"',
    ].join('\n');
    const res = sandbox.XrayParseConfig(tomlCfg);
    assert.strictEqual(res, '', 'TOML config should validate cleanly, got: ' + res);
    assert.ok(lastPassedToOrig);
    assert.strictEqual(lastPassedToOrig.inbounds[0].tag, 'vless-in');
    assert.strictEqual(lastPassedToOrig.inbounds[0].port, 443);
    assert.strictEqual(lastPassedToOrig.outbounds[0].protocol, 'freedom', 'anytls outbound should be sanitized for stock WASM');
    assert.strictEqual(lastPassedToOrig.outbounds[0].tag, 'anytls-out');
}

{
    lastPassedToOrig = null;
    const yamlCfg = [
        '---',
        '# XRUST YAML config',
        'log:',
        '  loglevel: info',
        'inbounds:',
        '  - tag: anytls-in',
        '    listen: "0.0.0.0"',
        '    port: 8443',
        '    protocol: anytls',
        '    settings:',
        '      users:',
        '        - password: secret',
        'outbounds:',
        '  - tag: direct',
        '    protocol: freedom',
        '    settings: {}',
        'routing:',
        '  rules:',
        '    - type: field',
        '      domain: ["geosite:private"]',
        '      outboundTag: direct',
    ].join('\n');
    const res = sandbox.XrayParseConfig(yamlCfg);
    assert.strictEqual(res, '', 'YAML config should validate cleanly, got: ' + res);
    assert.ok(lastPassedToOrig);
    assert.strictEqual(lastPassedToOrig.inbounds[0].tag, 'anytls-in');
    assert.strictEqual(lastPassedToOrig.inbounds[0].protocol, 'socks');
    assert.deepStrictEqual(lastPassedToOrig.routing.rules[0].domain, ['geosite:private']);
}

{
    const badToml = '[log]\nloglevel = [unterminated\n';
    const res = sandbox.XrayParseConfig(badToml);
    assert.ok(res.startsWith('TOML parse error:'), 'Expected TOML parse error, got: ' + res);
}

{
    const badYaml = '---\nlog:\n  loglevel: [unterminated\n';
    const res = sandbox.XrayParseConfig(badYaml);
    assert.ok(res.startsWith('YAML parse error:'), 'Expected YAML parse error, got: ' + res);
}

// 4. Test __xrustReformatPastedConfig
const reformat = sandbox.__xrustReformatPastedConfig;
const tomlDoc = '[log]\nloglevel = "warning"\n';
const yamlDoc = 'log:\n  loglevel: warning\n';
const jsonDoc = '{\n  "log": { "loglevel": "warning" }\n}\n';

const outboundJson = JSON.stringify({
    tag: 'proxy-out',
    protocol: 'vless',
    settings: { vnext: [{ address: 'example.com', port: 443 }] },
}, null, 2);

const inboundJson = JSON.stringify({
    tag: 'socks-in',
    listen: '127.0.0.1',
    port: 1080,
    protocol: 'socks',
    settings: { udp: true },
}, null, 2);

const ruleJson = JSON.stringify({
    type: 'field',
    domain: ['geosite:cn'],
    outboundTag: 'direct',
}, null, 2);

const fullJson = JSON.stringify({
    log: { loglevel: 'warning' },
    inbounds: [{ tag: 'in1', listen: '0.0.0.0', port: 443, protocol: 'vless' }],
    outbounds: [{ tag: 'direct', protocol: 'freedom' }],
}, null, 2);

// JSON doc -> null
assert.strictEqual(reformat(jsonDoc, outboundJson, 0), null);
// Non-JSON paste -> null
assert.strictEqual(reformat(tomlDoc, 'not json at all', 0), null);

// TOML reformatting
{
    const outToml = reformat(tomlDoc, outboundJson, 0);
    assert.ok(outToml && outToml.startsWith('[[outbounds]]\n'), 'Expected [[outbounds]], got:\n' + outToml);
    assert.ok(outToml.includes('tag = "proxy-out"'));
    assert.ok(outToml.includes('protocol = "vless"'));

    const inToml = reformat(tomlDoc, inboundJson, 0);
    assert.ok(inToml && inToml.startsWith('[[inbounds]]\n'), 'Expected [[inbounds]], got:\n' + inToml);
    assert.ok(inToml.includes('port = 1080'));

    const ruleToml = reformat(tomlDoc, ruleJson, 0);
    assert.ok(ruleToml && ruleToml.startsWith('[[routing.rules]]\n'), 'Expected [[routing.rules]], got:\n' + ruleToml);
    assert.ok(ruleToml.includes('outboundTag = "direct"'));

    const fullToml = reformat(tomlDoc, fullJson, 0);
    assert.ok(fullToml && fullToml.includes('[log]') && fullToml.includes('[[inbounds]]') && fullToml.includes('[[outbounds]]'));
    // Round-trip through XrayParseConfig
    assert.strictEqual(sandbox.XrayParseConfig(fullToml), '');
}

// YAML reformatting
{
    const outYaml = reformat(yamlDoc, outboundJson, 2);
    assert.ok(outYaml && outYaml.startsWith('  - tag: proxy-out\n'), 'Expected indented YAML list item, got:\n' + outYaml);
    assert.ok(outYaml.includes('    protocol: vless'));

    const inYaml = reformat(yamlDoc, inboundJson, 2);
    assert.ok(inYaml && inYaml.startsWith('  - tag: socks-in\n'), 'Expected indented YAML inbound, got:\n' + inYaml);
    assert.ok(inYaml.includes('    port: 1080'));

    const ruleYaml = reformat(yamlDoc, ruleJson, 4);
    assert.ok(ruleYaml && ruleYaml.startsWith('    - type: field\n'), 'Expected 4-space indented YAML rule, got:\n' + ruleYaml);
    assert.ok(ruleYaml.includes('      outboundTag: direct'));

    const fullYaml = reformat(yamlDoc, fullJson, 0);
    assert.ok(fullYaml && fullYaml.includes('log:\n') && fullYaml.includes('inbounds:\n') && fullYaml.includes('outbounds:\n'));
    // Round-trip through XrayParseConfig
    assert.strictEqual(sandbox.XrayParseConfig(fullYaml), '');
}

console.log('All wasm-shim-formats tests passed!');
