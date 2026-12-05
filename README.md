# Age of Mythology: Extended Edition for Android

Public source project for a native ARM64 Android port using static recompilation. The original Windows game is not included here; authorized game-dependent inputs and artifacts stay in the private `AoMEEFiles` repository.

The implementation starts from [`recomp-kit`](kit), pinned to `4a7da07447e59f02491484c17e4b35543f50f3dd` under its MIT license. That provides an existing PE32 guest runtime, translator, Android host, and build pipeline. It does not yet establish Age of Mythology compatibility. In particular, the kit's current D3D11 path is a limited 2D adapter; AoM EE's renderer must be proven and replaced or bridged before claiming a playable build.

## Progress

- Input archive identity and private storage are being validated.
- No PE translation, Android game build, menu, or gameplay result is claimed yet.
- Runtime milestones and evidence are tracked in the project handoff outside this public source repository.
