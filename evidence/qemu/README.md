# QEMU device log (local EVM)

`e2e-uart.log` is the unedited UART output of the real ESP32-C3 firmware (`kiln-demo-sensor`, ESP-IDF v6.0.3) running in
Espressif QEMU 9.2.2 while the real Kiln service served it. The registry behind the service ran on a **local EVM (anvil)
with the precompile test doubles**, not on QoreChain diana. It proves the device-side behaviour (quorum refusal with nothing
written, install after the second approval, A/B switch, self-test, anti-rollback counter). The live diana run is reported
separately in `docs/EVIDENCE.md` when it exists. Timings are emulated.

Reproduce: `pnpm --filter @kiln/service exec tsx test/qemu-e2e.ts` (needs Docker, Foundry's anvil and the pinned images).
