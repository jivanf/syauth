include Makefile

.PHONY: android-vault-host-test
android-vault-host-test:
	$(CARGO) build -p syauth-mobile --lib --example vault_ffi_peer
	cd syauth-android && SYAUTH_NATIVE_TEST_ROOT="$(CURDIR)" ./gradlew :app:testDebugUnitTest --tests '*Vault*Test' --rerun-tasks
