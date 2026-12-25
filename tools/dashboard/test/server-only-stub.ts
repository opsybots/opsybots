// SPDX-License-Identifier: Apache-2.0
// `server-only` throws when imported outside an RSC build (e.g. under Vitest).
// Tests alias it to this no-op so server modules can be unit-tested.
export {};
