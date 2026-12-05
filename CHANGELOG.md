# Changelog

## 0.1.0 (2026-12-05)


### Features

* optional keyed token digests, Ed25519 DPoP proofs, constant-time binding checks ([#20](https://github.com/TimSchoenle/tessera/issues/20)) ([283588d](https://github.com/TimSchoenle/tessera/commit/283588d0d9a94b84dc039233236d2e42a4b81c0e))
* read policy, DPoP settings and feed intervals from configuration ([#18](https://github.com/TimSchoenle/tessera/issues/18)) ([d27388f](https://github.com/TimSchoenle/tessera/commit/d27388f8c961fa0a2df3a3bc4dec49d550d83233))


### Bug Fixes

* refuse an access token whose header has a null crit ([#15](https://github.com/TimSchoenle/tessera/issues/15)) ([19a05c1](https://github.com/TimSchoenle/tessera/commit/19a05c1733c2edc5081e498f00466b313c783d77))
* refuse critical JWS extensions and tighten what the fuzz oracles found ([#12](https://github.com/TimSchoenle/tessera/issues/12)) ([821745e](https://github.com/TimSchoenle/tessera/commit/821745e0dce63616b7069943d87f442a437f63ca))


### Performance Improvements

* make a revocation cache write copy only the recent changes ([#16](https://github.com/TimSchoenle/tessera/issues/16)) ([0e70ae9](https://github.com/TimSchoenle/tessera/commit/0e70ae9522e20e6351d86de636414ee6b41b623e))
* **memory:** stop copying the whole store per transaction ([#17](https://github.com/TimSchoenle/tessera/issues/17)) ([bb0c069](https://github.com/TimSchoenle/tessera/commit/bb0c069f6ed35004ef4ffd884c3e872281258426))


### Code Refactoring

* replace hand-rolled key loading, date parsing and test executors with existing dependencies ([#14](https://github.com/TimSchoenle/tessera/issues/14)) ([e15fea5](https://github.com/TimSchoenle/tessera/commit/e15fea51633ab02867fbfca215214313c535d397))


### Build System

* import the tessera crates from TankoVault with their history ([#2](https://github.com/TimSchoenle/tessera/issues/2)) ([dd6d048](https://github.com/TimSchoenle/tessera/commit/dd6d048901e876a5590b6ade9acf58b1d04e0f29))


### Dependencies

* **deps:** lock file maintenance ([#27](https://github.com/TimSchoenle/tessera/issues/27)) ([d849583](https://github.com/TimSchoenle/tessera/commit/d849583a3bbd40e57f18739f5ebfc2b7f57c1d88))
* **deps:** pin dependencies ([#22](https://github.com/TimSchoenle/tessera/issues/22)) ([208ca3d](https://github.com/TimSchoenle/tessera/commit/208ca3db347d38972c73563326297f4b937be273))
