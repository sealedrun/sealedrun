import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import {
  type Delegation,
  type RekorReceipt,
  type Rfc3161Receipt,
  type SealedRunRecord,
  selectWitnesses,
  shippedWitnesses,
  VerificationError,
  verifyBundleAsync,
  verifyReceipt,
  verifyRekor,
  verifyRfc3161,
  verifyRun,
  verifyRunAsync,
  readBundle,
  type Witness,
  witnessCovers,
} from "../src/index.js";
import { type WitnessJson, witnessFromJson } from "../src/trust.js";

const SPEC = join(import.meta.dirname, "..", "..", "..", "spec");
const VECTORS = join(SPEC, "vectors");
const readJson = <T>(...parts: string[]): T =>
  JSON.parse(readFileSync(join(VECTORS, ...parts), "utf8")) as T;

type Case = {
  name: string;
  type: string;
  witness: string;
  receipt: Rfc3161Receipt | RekorReceipt;
  verified: boolean;
};
type Captured = { witness: string; receipt: Rfc3161Receipt };

const SIGSTORE = "https://timestamp.sigstore.dev/api/v1/timestamp";
const DIGICERT = "http://timestamp.digicert.com";

describe("shipped trust list", () => {
  test("matches the Python copy and names the three witnesses", () => {
    const python = readFileSync(
      join(SPEC, "..", "packages", "sealedrun-py", "src", "sealedrun", "trust", "witnesses.json"),
      "utf8",
    );
    const ours = readFileSync(join(import.meta.dirname, "..", "src", "witnesses.json"), "utf8");
    expect(ours).toBe(python);
    const witnesses = shippedWitnesses();
    expect(witnesses.map((w) => [w.type, w.uri])).toEqual([
      ["rfc3161", SIGSTORE],
      ["rfc3161", DIGICERT],
      ["rekor", "https://rekor.sigstore.dev"],
    ]);
    const rekor = witnesses[2]!;
    expect(rekor.logId).toBe("c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d");
    expect(selectWitnesses(witnesses, "rekor", "x", rekor.logId)).toEqual([rekor]);
    expect(selectWitnesses(witnesses, "rfc3161", DIGICERT)).toEqual([witnesses[1]]);
    expect(witnessCovers(witnesses[0]!, new Date("2026-09-28T00:00:00Z"))).toBe(true);
    expect(witnessCovers(witnesses[0]!, new Date("2025-01-01T00:00:00Z"))).toBe(false);
    expect(witnessCovers(rekor, new Date("2099-01-01T00:00:00Z"))).toBe(true);
  });
});

describe("captured receipt vectors", () => {
  const cases = readJson<Case[]>("anchors", "cases.json");
  test.each(cases.map((c) => [c.name, c] as const))("%s", async (_name, c) => {
    const receipt = Object.fromEntries(
      Object.entries(c.receipt).filter(([, v]) => v !== null),
    ) as unknown as Rfc3161Receipt & RekorReceipt;
    const anchor = { type: c.type, witness: c.witness, receipt };
    expect(await verifyReceipt(anchor, shippedWitnesses())).toBe(c.verified);
  });

  test("the captured public log entry verifies and its proof index is shard-local", async () => {
    const doc = readJson<{ witness: string; receipt: RekorReceipt }>(
      "anchors",
      "rekor-sigstore.json",
    );
    expect(doc.receipt.inclusion_proof.log_index).not.toBe(doc.receipt.log_index);
    expect(await verifyRekor(doc.receipt, doc.witness, shippedWitnesses())).toBe(true);
    const noTime = { ...doc.receipt };
    delete noTime.integrated_time;
    delete noTime.signed_entry_timestamp;
    expect(await verifyRekor(noTime, doc.witness, shippedWitnesses())).toBe(false);
    for (const bad of [0, -5, 1e18, 4_102_444_800, 1.5]) {
      const receipt = { ...doc.receipt, integrated_time: bad };
      expect(await verifyRekor(receipt, doc.witness, shippedWitnesses())).toBe(false);
    }
    const rsaKey = { ...doc.receipt, public_key: doc.receipt.public_key.replace("MFkw", "MFkx") };
    expect(await verifyRekor(rsaKey, doc.witness, shippedWitnesses())).toBe(false);
    const cosigned = {
      ...doc.receipt,
      inclusion_proof: {
        ...doc.receipt.inclusion_proof,
        checkpoint: doc.receipt.inclusion_proof.checkpoint.replace(
          "\n\n",
          "\n\n— witness.example AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        ),
      },
    };
    expect(await verifyRekor(cosigned, doc.witness, shippedWitnesses())).toBe(true);
  });

  test("a self-signed root offered in the receipt chain is never trusted", async () => {
    const sigstore = readJson<Captured>("anchors", "rfc3161-sigstore.json");
    const digicert = shippedWitnesses()[1]!;
    const wrongRoot: Witness = { ...digicert, uri: SIGSTORE };
    expect(sigstore.receipt.chain.length).toBe(2);
    expect(await verifyRfc3161(sigstore.receipt, SIGSTORE, [wrongRoot])).toBe(false);
    const stripped = { ...sigstore.receipt, chain: [] };
    expect(await verifyRfc3161(stripped, SIGSTORE, shippedWitnesses())).toBe(true);
  });

  test("full-chain token verifies without a receipt chain, wrong imprint algorithm fails", async () => {
    const digicert = readJson<Captured>("anchors", "rfc3161-digicert.json");
    expect(digicert.receipt.chain).toEqual([]);
    expect(await verifyRfc3161(digicert.receipt, DIGICERT, shippedWitnesses())).toBe(true);
    const other = { ...digicert.receipt, imprint_alg: "sha512" };
    expect(await verifyRfc3161(other, DIGICERT, shippedWitnesses())).toBe(false);
    const garbage = { ...digicert.receipt, token: "MAA=" };
    expect(await verifyRfc3161(garbage, DIGICERT, shippedWitnesses())).toBe(false);
  });
});

describe("hostile receipt vectors", () => {
  const doc = readJson<{ trust: WitnessJson[]; cases: Case[] }>("anchors", "hostile.json");
  const trust = doc.trust.map(witnessFromJson);
  test.each(doc.cases.map((c) => [c.name, c] as const))(
    "%s",
    async (_name, c) => {
      const receipt = c.receipt as Rfc3161Receipt;
      expect(await verifyRfc3161(receipt, c.witness, trust)).toBe(c.verified);
    },
    10_000,
  );
});

describe("anchor coverage vectors", () => {
  type CoverageCase = {
    name: string;
    trusted: boolean;
    strict_witness: boolean;
    max_approval_anchor_lag: number | null;
    records: SealedRunRecord[];
    expected: {
      error: string | null;
      unanchored_records: number;
      approval_anchors: { seq: number; lag_ms: number | null }[];
      findings: { check: string; seq: number }[];
    };
  };
  const doc = readJson<{ trust: WitnessJson[]; delegation: Delegation; cases: CoverageCase[] }>(
    "anchors",
    "coverage.json",
  );
  const trust = doc.trust.map(witnessFromJson);
  const delegations = new Map([[doc.delegation.delegation_id, doc.delegation]]);
  const options = (c: CoverageCase) => ({
    witnesses: c.trusted ? trust : [],
    ...(c.strict_witness ? { strictWitness: true } : {}),
    ...(c.max_approval_anchor_lag === null
      ? {}
      : { maxApprovalAnchorLag: c.max_approval_anchor_lag }),
  });

  test.each(doc.cases.map((c) => [c.name, c] as const))(
    "%s",
    async (_name, c) => {
      if (c.expected.error !== null) {
        await expect(verifyRunAsync(c.records, delegations, options(c))).rejects.toMatchObject({
          check: c.expected.error,
        });
        return;
      }
      const report = await verifyRunAsync(c.records, delegations, options(c));
      expect(report.unanchoredRecords).toBe(c.expected.unanchored_records);
      expect(report.approvalAnchors.map((a) => ({ seq: a.seq, lag_ms: a.lagMs }))).toEqual(
        c.expected.approval_anchors,
      );
      expect(report.findings.map((f) => ({ check: f.check, seq: f.seq }))).toEqual(
        c.expected.findings,
      );
      const ids = new Map(c.records.map((r) => [r.seq, r.record_id]));
      for (const entry of [...report.approvalAnchors, ...report.findings]) {
        expect(entry.recordId).toBe(ids.get(entry.seq));
      }
    },
    10_000,
  );

  test("a late finding names the lag and the limit", async () => {
    const late = doc.cases.find((c) => c.name === "anchored-late")!;
    const report = await verifyRunAsync(late.records, delegations, options(late));
    expect(report.findings[0]?.reason).toBe(
      "a witness saw this approval 600.000 s after it was recorded, limit 5 s",
    );
  });

  const named = (name: string) => doc.cases.find((c) => c.name === name)!;

  test("strict mode fails a run without a verified anchor", async () => {
    const bare = named("strict-no-anchor");
    const loose = await verifyRunAsync(bare.records, delegations, { witnesses: trust });
    expect(loose.anchors).toBe(0);
    await expect(
      verifyRunAsync(bare.records, delegations, { witnesses: trust, strictWitness: true }),
    ).rejects.toMatchObject({ check: "witness", reason: "run has no witness-verified anchor" });
  });

  test("a record dated after the witness time is a finding, a failure in strict mode", async () => {
    const future = named("records-dated-after-the-witness-time");
    const report = await verifyRunAsync(future.records, delegations, { witnesses: trust });
    expect(report.findings[1]?.reason).toBe(
      "occurred_at is 18000.000 s after a witness saw a chain head that covers this record, allowance 300 s",
    );
    await expect(
      verifyRunAsync(future.records, delegations, { witnesses: trust, strictWitness: true }),
    ).rejects.toMatchObject({ check: "time.after_witness", seq: 0 });
  });

  test("anchor checks carry the witness time of verified anchors only", async () => {
    const once = named("anchored-at-once");
    const report = await verifyRunAsync(once.records, delegations, { witnesses: trust });
    expect(report.anchorChecks.map((c) => [c.seq, c.anchoredSeq])).toEqual([[3, 2]]);
    const seenAt = Date.parse(report.anchorChecks[0]!.witnessedAt!);
    expect(seenAt - Date.parse(once.records[2]!.occurred_at)).toBe(2000);
    const untrusted = await verifyRunAsync(once.records, delegations, { witnesses: [] });
    expect(untrusted.anchorChecks).toEqual([{ seq: 3, anchoredSeq: 2, witnessedAt: null }]);
    expect(verifyRun(once.records, delegations).anchorChecks).toEqual(untrusted.anchorChecks);
  });

  test("the synchronous check verifies no witness and reports no anchor finding", () => {
    const late = doc.cases.find((c) => c.name === "anchored-late")!;
    const report = verifyRun(late.records, delegations);
    expect(report.unanchoredRecords).toBe(3);
    expect(report.approvalAnchors.map((a) => a.lagMs)).toEqual([null]);
    expect(report.findings).toEqual([]);
  });
});

describe("reference run", () => {
  const records = readFileSync(join(VECTORS, "records", "valid-run.jsonl"), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as SealedRunRecord);
  const delegation = readJson<Delegation>("delegations", "valid.json");
  const delegations = new Map([[delegation.delegation_id, delegation]]);

  test("its anchor is a verified Sigstore time-stamp", async () => {
    const report = await verifyRunAsync(records, delegations);
    expect([report.anchors, report.anchorsWitnessVerified]).toEqual([1, 1]);
    const untrusted = await verifyRunAsync(records, delegations, { witnesses: [] });
    expect([untrusted.anchors, untrusted.anchorsWitnessVerified]).toEqual([1, 0]);
    await expect(
      verifyRunAsync(records, delegations, { witnesses: [], strictWitness: true }),
    ).rejects.toMatchObject({ check: "witness", seq: 6 } satisfies Partial<VerificationError>);
  });

  test("bundle verification fills the count per run", async () => {
    const bundle = readBundle(new Uint8Array(readFileSync(join(VECTORS, "bundle", "valid.zip"))));
    const report = await verifyBundleAsync(bundle);
    expect(report.runs.map((r) => r.anchorsWitnessVerified)).toEqual([1]);
    expect(report.runs.map((r) => r.unanchoredRecords)).toEqual([2]);
    expect(report.runs[0]?.approvalAnchors.map((a) => [a.seq, a.lagMs])).toEqual([[5, 1018027000]]);
  });
});
