# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- The devicelist and bundle are now published directly instead of through _libpurple_, which silently dropped them when the server domain's feature discovery doesn't list PEP. This happens on newer servers that only advertise PEP on the account's bare JID, as specified by the PEP XEP since version 1.2. ([#194](https://github.com/gkdr/lurch/issues/194)) (thanks, [@nicorees](https://github.com/nicorees)!)
- Updated _libomemo_ submodule to `0.8.2`.
  This publishes PEP nodes for devicelist and bundle items with ID `current`, as recommended in the XEP, likely fixing some compatibility bugs such as the own device disappearing from the devicelist seen by other clients.
- The own and contacts' devicelists are now fetched with all items, and the item with ID `current` is used. Previously an outdated item next to it could be read and republished as `current`, dropping other devices of the own account. Outdated items on the own node are retracted.
- Invalid and duplicate device IDs are dropped before importing a devicelist. Previously the first invalid ID hid all devices after it, so lurch republished the list at every notification and added its own ID each time.
- A failed request for the own devicelist, e.g. a timeout, no longer results in publishing a list containing only the own device. Only `item-not-found` does.
- The own devicelist is now recognized by its full JID instead of a prefix match.
- The vendored libomemo is rebuilt when its sources change.
- Switched to `pkg-config` to find _libgcrypt_, as newer distributions don't ship `libgcrypt-config` anymore and the plugin failed to load there. ([#192](https://github.com/gkdr/lurch/pull/192)) (thanks, [@0mWh](https://github.com/0mWh)!)
- Set `CMAKE_POLICY_VERSION_MINIMUM=3.5`, so the vendored `libsignal-protocol-c` builds with CMake 4 which comes with newer distros.
- Exposed `lurch_util_axc_log_func()` in the `.h` file so its unit tests can properly access it, fixing a new compile error.
- Removed unused variable from `lurch_bundle_request_cb()`.


## [0.7.0] - 2021-02-12
### Added
- This file.
- An API reachable through _libpurple_ signals. See `lurch_api.h` for details and usage.
- Testing setup using _cmocka_ and tests for new modules.
- CI setup running the tests in _appveyor_ and reporting coverage results to _codecov_.
- The possibility to dynamically link against the submodule libaries. ([#151](https://github.com/gkdr/lurch/pull/151)) (thanks, [@fortysixandtwo](https://github.com/fortysixandtwo)!)

### Changed
- A new `/command` handler using the API, replacing the old implementation. The commands are a bit different and some are new.
- Updated _libomemo_ submodule to 0.7.1. See the [changelog](https://github.com/gkdr/libomemo/blob/master/CHANGELOG.md) for details.
- Updated _axc_ submodule to 0.3.4. See the [changelog](https://github.com/gkdr/axc/blob/master/CHANGELOG.md) for details.

### Removed
- The `lurch_initialised` setting in the `accounts.xml`.

### Fixed
- Warnings are no longer displayed at level "error".
- Use constants instead of magic numbers for conversation type checks.
- Some forgotten module name parameters for libpurple logging functions.
- Report skipped messages in conversation window and not just the debug log. ([#150](https://github.com/gkdr/lurch/pull/150)) (thanks, [@agx](https://github.com/agx)!)
- Failing tests on certain platforms. ([#153](https://github.com/gkdr/lurch/pull/153)) (thanks, [@agx](https://github.com/agx)!)
- Format the DB filenames in the README as code so they're not rendered as `mailto:` links. ([#130](https://github.com/gkdr/lurch/pull/130)) (thanks, [@msiism](https://github.com/msiism)!)
- Some memory handling improvements. ([#160](https://github.com/gkdr/lurch/pull/160), [#161](https://github.com/gkdr/lurch/pull/161)) (thanks, [@root-hardenedvault](https://github.com/root-hardenedvault)!)

## [0.6.8] and below
Lost to git commit logs and GitHub releases page.
