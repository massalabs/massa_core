// Completes mldsa65_ed25519_cross_check.json with signatures made outside core_signature, by
// node:crypto (OpenSSL): an independent implementation of key version 1.
//
//   KEY_V1_VECTORS_OUT=$PWD/signature/test_vectors/mldsa65_ed25519_cross_check.json \
//       cargo test -p core_signature write_key_v1_cross_check_vectors -- --ignored
//   node signature/test_vectors/sign_with_node.mjs signature/test_vectors/mldsa65_ed25519_cross_check.json
//
// The first command writes the secrets, the public keys and the signatures of core_signature.
// This script derives the keys again from the secrets, refuses to go on if a public key or a
// message representative differs or if a signature of core_signature does not verify, then
// adds its own signature to each case. test_v1_cross_check_with_node_crypto checks the result.
// Needs Node.js 24.8 or later with OpenSSL 3.5 or later (ML-DSA, and its context string).
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const KEY_VERSION = 1;
const MLDSA_PUBLIC_KEY = 1952;
const MLDSA_SIGNATURE = 3309;
const ascii = (text) => Buffer.from(text, "ascii");
const hex = (text) => Buffer.from(text, "hex");
const PREFIX = ascii("CompositeAlgorithmSignatures2025");
const LABEL = ascii("COMPSIG-MLDSA65-Ed25519-SHA512");
const MLDSA_SEED_LABEL = ascii("massa/key-v1/ML-DSA-65 seed");
const ED25519_SECRET_LABEL = ascii("massa/key-v1/Ed25519 secret");
// DER around the raw keys: PKCS#8 with the 32-byte seed, SPKI with the public key
const DER = {
  ed25519: { pkcs8: hex("302e020100300506032b657004220420"), spki: hex("302a300506032b6570032100") },
  mldsa65: {
    pkcs8: hex("3034020100300b060960864801650304031204228020"),
    spki: hex("308207b2300b0609608648016503040312038207a100"),
  },
};
const privateKey = (scheme, seed) =>
  createPrivateKey({ key: Buffer.concat([DER[scheme].pkcs8, seed]), format: "der", type: "pkcs8" });
const publicKey = (scheme, raw) =>
  createPublicKey({ key: Buffer.concat([DER[scheme].spki, raw]), format: "der", type: "spki" });
const rawPublicKey = (key, size) => {
  const spki = createPublicKey(key).export({ format: "der", type: "spki" });
  return spki.subarray(spki.length - size);
};
const derive = (label, secret) => createHash("sha512").update(label).update(secret).digest().subarray(0, 32);
const representative = (hash) =>
  Buffer.concat([PREFIX, LABEL, Buffer.from([0]), createHash("sha512").update(hash).digest()]);
const fail = (message) => {
  console.error(message);
  process.exit(1);
};

const file = process.argv[2] ?? fail("usage: node sign_with_node.mjs <vectors file>");
const vectors = JSON.parse(readFileSync(file, "utf8"));
for (const c of vectors.cases) {
  const secret = hex(c.secret);
  const mldsa = privateKey("mldsa65", derive(MLDSA_SEED_LABEL, secret));
  const ed25519 = privateKey("ed25519", derive(ED25519_SECRET_LABEL, secret));
  const raw = Buffer.concat([rawPublicKey(mldsa, MLDSA_PUBLIC_KEY), rawPublicKey(ed25519, 32)]);
  const versioned = Buffer.concat([Buffer.from([KEY_VERSION]), raw]);
  if (versioned.toString("hex") !== c.publicKey) fail(`public key of secret ${c.secret} differs`);
  const m = representative(hex(c.hash));
  if (m.toString("hex") !== c.messageRepresentative) fail(`message representative of ${c.secret} differs`);
  const theirs = hex(c.signatureRust);
  const verifies =
    theirs[0] === KEY_VERSION &&
    theirs.length === 1 + MLDSA_SIGNATURE + 64 &&
    verify(null, m, { key: publicKey("mldsa65", raw.subarray(0, MLDSA_PUBLIC_KEY)), context: LABEL }, theirs.subarray(1, 1 + MLDSA_SIGNATURE)) &&
    // the context is bound: the same component does not verify with the empty one
    !verify(null, m, publicKey("mldsa65", raw.subarray(0, MLDSA_PUBLIC_KEY)), theirs.subarray(1, 1 + MLDSA_SIGNATURE)) &&
    verify(null, m, publicKey("ed25519", raw.subarray(MLDSA_PUBLIC_KEY)), theirs.subarray(1 + MLDSA_SIGNATURE));
  if (!verifies) fail(`signatureRust of secret ${c.secret} does not verify`);
  // RFC 10073: pure ML-DSA with the Label as context, pure Ed25519, both over M'
  c.signatureNode = Buffer.concat([
    Buffer.from([KEY_VERSION]),
    sign(null, m, { key: mldsa, context: LABEL }),
    sign(null, m, ed25519),
  ]).toString("hex");
}
writeFileSync(file, JSON.stringify(vectors, null, 2) + "\n");
console.log(`${vectors.cases.length} cases: keys and message representatives agree, signatures of core_signature verify, signatures of node:crypto added`);
