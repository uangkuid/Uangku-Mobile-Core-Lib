// jsBrowserTest: same budget as the nodejs testTask (useMocha { timeout = "120s" }). Karma's
// mocha default is 2s, far below an RSA-4096 key generation (random, often several seconds) or
// the 600k-iteration KDF vector gate.
config.client = config.client || {};
config.client.mocha = Object.assign({}, config.client.mocha, { timeout: 120000 });
config.browserNoActivityTimeout = Math.max(config.browserNoActivityTimeout || 0, 120000);
