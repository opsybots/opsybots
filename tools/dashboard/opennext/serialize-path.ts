// SPDX-License-Identifier: Apache-2.0
/**
 * The WHATWG serialization of a request path, the path the converter hands OpenNext
 * (apigw-converter.ts step 7). OpenNext runs the proxy's matcher on the
 * path it is given, then its handleRewrites replaces that path with new URL(url).pathname and
 * routes and renders the result, so a path this function would change is one the matcher and the
 * renderer would otherwise read differently. Serialized first, they read one path.
 *
 * This resolves "." and ".." segments and their percent-encoded forms (%2e, %2E, .%2e, %2e.),
 * turns "\" into "/", and percent-encodes what WHATWG encodes (spaces, `"<>` and the like,
 * non-ASCII); it keeps existing escapes such as %2F, %25 and %20 as they are. Browsers already send
 * serialized paths, so for them it is the identity.
 *
 * The concatenated form, not new URL(path, origin), so that a path starting "//" stays a path
 * instead of becoming an authority.
 */
export function serializePath(path: string): string {
  return new URL(`http://x${path.startsWith("/") ? path : `/${path}`}`).pathname;
}
