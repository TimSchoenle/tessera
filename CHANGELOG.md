# Changelog

## [0.2.3](https://github.com/TimSchoenle/tessera/compare/v0.2.2...v0.2.3) (2027-01-02)


### Dependencies

* **deps:** update rust crate thiserror to v2.0.26 ([#78](https://github.com/TimSchoenle/tessera/issues/78)) ([794349e](https://github.com/TimSchoenle/tessera/commit/794349e2e6d6adaed239ccda527e720a04c44f7a))
* **deps:** update rust crate thiserror to v2.0.27 ([#81](https://github.com/TimSchoenle/tessera/issues/81)) ([9992114](https://github.com/TimSchoenle/tessera/commit/99921144b5a8cbdd8b0fd11f4362b80db8beaf16))

## [0.2.2](https://github.com/TimSchoenle/tessera/compare/v0.2.1...v0.2.2) (2026-12-29)


### Dependencies

* **deps:** lock file maintenance ([#74](https://github.com/TimSchoenle/tessera/issues/74)) ([62703d6](https://github.com/TimSchoenle/tessera/commit/62703d669eff361fdbd6c4c38d8e1cd818511b2b))
* **deps:** update rust crate axum-extra to v0.12.7 ([#66](https://github.com/TimSchoenle/tessera/issues/66)) ([648d9d6](https://github.com/TimSchoenle/tessera/commit/648d9d627a99da136c8154dcf6170a8ce93e864d))
* **deps:** update rust crate jsonwebtoken to v12 ([#26](https://github.com/TimSchoenle/tessera/issues/26)) ([f75be1a](https://github.com/TimSchoenle/tessera/commit/f75be1a8d3775290133887c956fe35098e7178bd))
* **deps:** update rust crate testcontainers-modules to v0.16.0 ([#50](https://github.com/TimSchoenle/tessera/issues/50)) ([3a45b89](https://github.com/TimSchoenle/tessera/commit/3a45b894182f4d3d9f13aab978c7f718321b5abc))
* **deps:** update rust crate thiserror to v2.0.24 ([#69](https://github.com/TimSchoenle/tessera/issues/69)) ([f82b145](https://github.com/TimSchoenle/tessera/commit/f82b145ff10765ab5d7503a45c2bc6dda89e6521))
* **deps:** update rust crate tokio to v1.55.0 ([#62](https://github.com/TimSchoenle/tessera/issues/62)) ([55ec0a6](https://github.com/TimSchoenle/tessera/commit/55ec0a69ce144252d6dc2f7884ee606164bf91f5))
* **deps:** update rust crate uuid to v1.30.0 ([#70](https://github.com/TimSchoenle/tessera/issues/70)) ([d79f861](https://github.com/TimSchoenle/tessera/commit/d79f861aef8aa42b68a89c8a785e7815b597bec6))
* **deps:** update wasm-bindgen ([#73](https://github.com/TimSchoenle/tessera/issues/73)) ([4812f07](https://github.com/TimSchoenle/tessera/commit/4812f07c579c5d877896a765431180752033e108))

## [0.2.1](https://github.com/TimSchoenle/tessera/compare/v0.2.0...v0.2.1) (2026-12-19)


### Dependencies

* **deps:** update rust crate httpdate to v1.0.4 ([#52](https://github.com/TimSchoenle/tessera/issues/52)) ([a5e1230](https://github.com/TimSchoenle/tessera/commit/a5e1230e147948220626509ffefb6ff250c20275))
* **deps:** update rust crate rand to v0.10.5 ([#44](https://github.com/TimSchoenle/tessera/issues/44)) ([6f5c62e](https://github.com/TimSchoenle/tessera/commit/6f5c62ec7b9b2062a41ce63168447aae4d5e958b))
* **deps:** update rust crate tokio to v1.54.2 ([#48](https://github.com/TimSchoenle/tessera/issues/48)) ([40b7ad0](https://github.com/TimSchoenle/tessera/commit/40b7ad0254d7f2a91edf7103c5aad345444f5774))
* **deps:** update rust crate tracing to v0.1.45 ([#54](https://github.com/TimSchoenle/tessera/issues/54)) ([cbd8d0e](https://github.com/TimSchoenle/tessera/commit/cbd8d0ec669ae20f277015c6f606c1480e566848))

## [0.2.0](https://github.com/TimSchoenle/tessera/compare/v0.1.0...v0.2.0) (2026-12-12)


### Features

* **client:** classify refusal challenges and renew a refused token ([#40](https://github.com/TimSchoenle/tessera/issues/40)) ([7b3fc3e](https://github.com/TimSchoenle/tessera/commit/7b3fc3e276fe27be1d1842ca069653e5bdaa36ca))


### Dependencies

* **deps:** lock file maintenance ([#29](https://github.com/TimSchoenle/tessera/issues/29)) ([2b9c003](https://github.com/TimSchoenle/tessera/commit/2b9c00356900ebdf5f2149ede96b6bacddca69aa))
* **deps:** update rust crate getrandom to v0.4.4 ([#37](https://github.com/TimSchoenle/tessera/issues/37)) ([8052bb1](https://github.com/TimSchoenle/tessera/commit/8052bb16980cd6be49a2b1630aff15b62c51d7c9))
* **deps:** update rust crate serde to v1.0.230 ([#39](https://github.com/TimSchoenle/tessera/issues/39)) ([d073b18](https://github.com/TimSchoenle/tessera/commit/d073b1892d70ea117946a51c4e97e7e9e6c874b7))
* **deps:** update rust crate serde_json to v1.0.157 [security] ([#31](https://github.com/TimSchoenle/tessera/issues/31)) ([63dc82a](https://github.com/TimSchoenle/tessera/commit/63dc82a6cda4d67812f43df7df5794c9d3ee5196))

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
