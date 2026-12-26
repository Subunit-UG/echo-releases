#!/usr/bin/env node
// Encrypts the unsigned build for the signing job and opens it there.
//
// This repository is public, so workflow artifacts are readable by others. The build
// job encrypts with the public key in scripts/signing/; only the signing job, inside
// the protected release-signing environment, receives the private key. The signing job
// opens exactly the file whose SHA-256 the build job reported.
//
//   release-handover.mjs check-key                  the public key is present and strong enough
//   release-handover.mjs seal <input> <new output>  prints the SHA-256 of the output
//   release-handover.mjs open <input> <new output>  needs HANDOVER_SHA256 and RELEASE_HANDOVER_PRIVATE_KEY
//
// File layout: magic, wrapped key length (2 bytes), wrapped key, nonce (12), tag (16), ciphertext.
// Only fixed messages are printed.
import {
  constants, createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, privateDecrypt,
  publicEncrypt, randomBytes,
} from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const MAGIC = Buffer.from("ECHO-HANDOVER-1\n");
const KEY_FILE = join(dirname(fileURLToPath(import.meta.url)), "signing", "handover-public-key.b64");
const OAEP = { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" };
const sha256 = (data) => createHash("sha256").update(data).digest("hex");

function attempt(message, action) {
  try {
    return action();
  } catch {
    console.log(`::error::Release handover: ${message}`);
    process.exit(1);
  }
}

function strong(key) {
  if (key.asymmetricKeyType !== "rsa" || key.asymmetricKeyDetails.modulusLength < 3072) throw new Error();
  return key;
}

const publicKey = () => attempt("scripts/signing/handover-public-key.b64 is missing or not an RSA key with at least 3072 bits", () => {
  const pem = Buffer.from(readFileSync(KEY_FILE, "utf8"), "base64").toString("utf8");
  // createPublicKey would also accept a private key; that must never be committed here.
  if (!pem.startsWith("-----BEGIN PUBLIC KEY-----\n")) throw new Error();
  return strong(createPublicKey(pem));
});

function seal(input, output) {
  const key = publicKey();
  const digest = attempt("the build could not be encrypted", () => {
    const contentKey = randomBytes(32);
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", contentKey, nonce);
    const ciphertext = [cipher.update(readFileSync(input)), cipher.final()];
    const wrapped = publicEncrypt({ key, ...OAEP }, contentKey);
    const length = Buffer.alloc(2);
    length.writeUInt16BE(wrapped.length);
    const sealed = Buffer.concat([MAGIC, length, wrapped, nonce, cipher.getAuthTag(), ...ciphertext]);
    writeFileSync(output, sealed, { flag: "wx", mode: 0o600 });
    return sha256(sealed);
  });
  console.log(digest);
}

function open(input, output) {
  const expected = process.env.HANDOVER_SHA256 ?? "";
  const sealed = attempt("the encrypted build is missing", () => readFileSync(input));
  // The digest decides first: anyone can encrypt to a public key.
  attempt("the encrypted build is not the one the build job reported", () => {
    if (!/^[0-9a-f]{64}$/.test(expected) || sha256(sealed) !== expected) throw new Error();
  });
  const key = attempt("RELEASE_HANDOVER_PRIVATE_KEY is missing or not an RSA key with at least 3072 bits", () =>
    strong(createPrivateKey(process.env.RELEASE_HANDOVER_PRIVATE_KEY ?? "")));
  attempt("the encrypted build cannot be opened", () => {
    let at = 0;
    const take = (length) => {
      if (at + length > sealed.length) throw new Error();
      return sealed.subarray(at, (at += length));
    };
    if (!take(MAGIC.length).equals(MAGIC)) throw new Error();
    const contentKey = privateDecrypt({ key, ...OAEP }, take(take(2).readUInt16BE()));
    const decipher = createDecipheriv("aes-256-gcm", contentKey, take(12), { authTagLength: 16 });
    decipher.setAuthTag(take(16));
    const plain = [decipher.update(sealed.subarray(at)), decipher.final()];
    writeFileSync(output, Buffer.concat(plain), { flag: "wx", mode: 0o600 });
  });
  console.log("PASS release handover opened");
}

const [command, input, output, ...rest] = process.argv.slice(2);
if (command === "check-key" && !input) {
  publicKey();
  console.log("PASS release handover key");
} else if (command === "seal" && output && !rest.length) seal(input, output);
else if (command === "open" && output && !rest.length) open(input, output);
else {
  console.error("usage: release-handover.mjs check-key | seal <input> <output> | open <input> <output>");
  process.exit(64);
}
