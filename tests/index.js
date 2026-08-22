// Test entry aggregator for `npm test` (package.json script: `node --test tests/`).
//
// WHY THIS FILE EXISTS:
// Node 24.x treats positional args of `node --test` as glob patterns. A bare
// directory like `tests/` glob-matches only the directory itself, which is then
// run as a module and fails with MODULE_NOT_FOUND — directory args to `--test`
// regressed on Windows in Node 20+ (open upstream issues:
// nodejs/node#64555 "directory arguments to --test fail with MODULE_NOT_FOUND
// on Windows", nodejs/node#64637, nodejs/node#64824).
//
// `node --test tests/` resolves the directory entry through `tests/index.js`,
// which aggregates the real test files. The individual files below stay
// independently runnable, e.g. `node --test tests/protocol.test.js`.

import './protocol.test.js';
import './engine.test.js';
import './integrity.test.js';
import './allowips.test.js';
import './config.test.js';
import './loopback.test.js';
import './listener.test.js';
import './verifier.test.js';
import './refresh.test.js';
import './device-binding.test.js';
import './challenge.test.js';
import './ratelimit.test.js';
import './tls.test.js';
import './integration/login-dataplane.test.js';
import './integration/settings-api.test.js';
import './integration/token-once.test.js';
import './integration/crypto-off.test.js';
import './integration/hot-reload.test.js';
import './integration/insecure-remote.test.js';
import './integration/token-tier.test.js';
import './integration/refresh.test.js';
import './integration/login-register-seq.test.js';
import './security.test.js';
import './package.test.js';
import './wsutil.test.js';
import './transport.test.js';
import './mobile-adapt.test.js';
import './login-page.test.js';
import './transport-refresh.test.js';
import './device-refresh-client.test.js';
import './session.test.js';
import './randomuuid-shim.test.js';
