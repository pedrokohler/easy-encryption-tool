import React, { ChangeEvent, useState } from "react";
import styles from "./App.module.css";
import { encrypt, decrypt } from "./crypto";
import type { DecryptError, MessageFormat } from "./crypto/types";
import { estimateStrength, type StrengthResult } from "./security/strength";

const OLDER_FORMAT_NOTES: Record<Exclude<MessageFormat, "v2">, string> = {
  v1: "This message uses the older v1 format (PBKDF2-SHA-256, 200,000 iterations).",
  legacy:
    "This message uses the oldest format (AES-128-CBC with the secret as the key: no key stretching, no tamper check).",
};

interface OlderMessage {
  format: Exclude<MessageFormat, "v2">;
  plainText: string;
}

export default function App() {
  const [text, setText] = useState("");
  const [result, setResult] = useState("");
  const [secret, setSecret] = useState("");
  const [secretByteLength, setSecretByteLength] = useState(0);
  const [strength, setStrength] = useState<StrengthResult>(() =>
    estimateStrength("")
  );
  const [busy, setBusy] = useState(false);
  const [olderMessage, setOlderMessage] = useState<OlderMessage | null>(null);
  const [status, setStatus] = useState("");

  const handleOnMessageChange = (event: ChangeEvent<HTMLTextAreaElement>) => {
    const value = event.target.value;
    setText(value);
  };

  const handleOnSecretChange = (event: ChangeEvent<HTMLInputElement>) => {
    const value = event.target.value;
    const secretBytes = new TextEncoder().encode(value);
    setSecretByteLength(secretBytes.length);
    setSecret(value);
    setStrength(estimateStrength(value));
  };

  const resetOutput = () => {
    setResult("");
    setOlderMessage(null);
    setStatus("");
  };

  const handleEncryption = async () => {
    resetOutput();
    setBusy(true);
    try {
      setResult(await encrypt(text, secret));
    } finally {
      setBusy(false);
    }
  };

  const handleDecryption = async () => {
    resetOutput();
    setBusy(true);
    try {
      const { plainText, format } = await decrypt(text, secret);
      setResult(plainText);
      if (format !== "v2") setOlderMessage({ format, plainText });
    } catch (e: any) {
      const err = e as DecryptError | Error;
      // Maintain previous UX messages
      if ((err as any)?.code === "LEGACY_SECRET_LENGTH") {
        window.alert("Legacy encrypted messages require a 16-byte secret");
        return;
      }
      switch (true) {
        case err.message === "unable to decrypt data": {
          window.alert("Wrong secret");
          return;
        }
        case /invalid iv length|invalid encrypted message format/.test(
          err.message
        ): {
          window.alert("Invalid encrypted message format");
          return;
        }
        default:
          window.alert(err.message);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleReEncryption = async () => {
    if (!olderMessage) return;
    setBusy(true);
    try {
      setResult(await encrypt(olderMessage.plainText, secret));
      setOlderMessage(null);
      setStatus(
        "Re-encrypted in the current format. Replace the old message with this one."
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className={styles.main}>
      <div className={styles.container}>
        <h1>Secret</h1>
        <input
          className={styles.input}
          value={secret}
          onChange={handleOnSecretChange}
        />
        <div className={styles.meterContainer}>
          <div
            className={styles.meterFill}
            style={{
              width: `${[5, 25, 50, 75, 100][strength.score]}%`,
              backgroundColor: [
                "#e74c3c",
                "#e67e22",
                "#f1c40f",
                "#2ecc71",
                "#27ae60",
              ][strength.score],
            }}
          />
        </div>
        <div className={styles.meterLabel}>{`Strength: ${
          strength.label
        } (${Math.round(strength.entropyBits)} bits est.)`}</div>
        <span>{`Byte length: ${secretByteLength}`}</span>
        <span>
          New messages use AES-256-GCM with a PBKDF2-SHA-512 key. Older
          messages still decrypt here (the oldest format needs a 16-byte
          secret).
        </span>
      </div>
      <div className={styles.splitContainer}>
        <div className={styles.splitContainerContent}>
          <h1>Message</h1>
          <textarea
            className={styles.textarea}
            value={text}
            onChange={handleOnMessageChange}
          />
          <div className={styles.controls}>
            <button
              className={styles.button}
              onClick={handleEncryption}
              disabled={busy}
            >
              Encrypt
            </button>
            <button
              className={styles.button}
              onClick={handleDecryption}
              disabled={busy}
            >
              Decrypt
            </button>
          </div>
        </div>
        <div className={styles.splitContainerContent}>
          <h1>Result</h1>
          <textarea className={styles.textarea} value={result} readOnly />
          {olderMessage ? (
            <div className={styles.notice} role="status">
              <span>
                {OLDER_FORMAT_NOTES[olderMessage.format]} Re-encrypting uses the
                Secret above; change it first if you want a new one.
              </span>
              <button
                className={styles.button}
                onClick={handleReEncryption}
                disabled={busy}
              >
                Re-encrypt in the current format
              </button>
            </div>
          ) : status ? (
            <div className={styles.notice} role="status">
              <span>{status}</span>
            </div>
          ) : (
            <div className={styles.controlsPlaceholder} aria-hidden="true" />
          )}
        </div>
      </div>
    </main>
  );
}
