/**
 * @cryptokey/ckxk v0.1.0 —— CKX-K 协议 v0.4 参考实现（RP 侧 + Keyer 侧薄封装）
 *
 * 使用：
 *   import { buildM, verifyEnrollment } from 'https://cryptokey.im/ckx/key/sdk/ckxk.esm.js';
 *   // 或（已发布到 npm 时）import { ... } from '@cryptokey/ckxk';
 *
 * 本库只保证「字节一致」与「拒绝不合规输入」，不提供任何 UI / 存储 / 传输 / TOTP 兼容。
 */

export declare const PROTO_VER: 0x04;
export declare const MAGIC: 'CKXK1';
export declare const ENVELOPE_MAGIC: 'CKXKE1';
export declare const KIND: Readonly<{ enroll: 0x01; login: 0x02; revoke: 0x03 }>;

export type Kind = 0x01 | 0x02 | 0x03;
/** generation 接受 number 或 bigint；内部按 u64 处理（number 超过 2^53 会失真，请用 bigint）。 */
export type Generation = number | bigint;
export type Bytes = Uint8Array;

export interface MFields {
  kind: Kind;
  /** 小写 ASCII 域名，与 origin 的 host 严格一致 */
  rpId: string;
  /** 规范式：https://<ascii 小写 host>:<port>（必须显式端口） */
  origin: string;
  credId: Bytes;
  challenge: Bytes;
  generation: Generation;
}

export interface EnvelopeFields {
  kind: Kind;
  origin: string;
  challenge: Bytes;
  /** v4.1 起用于服务端一次性认领；**不参与签名消息**（传空 Uint8Array 亦可） */
  sid?: Bytes;
}

export interface ParsedM extends MFields {
  /** 解析出的版本号（当前恒为 4） */
  ver: number;
}

export declare function buildM(fields: MFields): Bytes;
export declare function parseM(m: Bytes): ParsedM;
/** 严格校验 origin 与 rpId 的对应关系；不合规直接抛 CkxkError。 */
export declare function assertOrigin(origin: string, rpId: string): void;
export declare function buildEnvelope(fields: EnvelopeFields): Bytes;

export declare function importPublicKey(raw32: Bytes): Promise<CryptoKey>;
/** PKCS#8 DER（Node 导出的 ed25519 私钥可直接用） */
export declare function importPrivateKeyPkcs8(pkcs8: Bytes): Promise<CryptoKey>;
export declare function signM(privateKey: CryptoKey, m: Bytes): Promise<Bytes>;
export declare function verifyM(publicKey: CryptoKey, m: Bytes, signature: Bytes): Promise<boolean>;

/** Keyer 侧（生成回传用；RP 一般不需要） */
export declare function signEnrollment(args: {
  privateKey: CryptoKey; credId: Bytes; rpId: string; origin: string; nonce: Bytes; generation?: Generation;
}): Promise<Bytes>;
export declare function signLogin(args: {
  privateKey: CryptoKey; credId: Bytes; rpId: string; origin: string; challenge: Bytes; generation?: Generation;
}): Promise<Bytes>;
export declare function signRevoke(args: {
  privateKey: CryptoKey; credId: Bytes; rpId: string; origin: string; challenge: Bytes; generation: Generation;
}): Promise<Bytes>;
export declare function signEnvelope(
  privateKey: CryptoKey, fields: EnvelopeFields,
): Promise<{ signature: Bytes; envelope: Bytes; /** @deprecated 兼容别名，等于 envelope */ e: Bytes }>;

/** RP 侧：校验 F1 信封（用你自己配对时公布的 RP 公钥） */
export declare function verifyEnvelope(
  publicKeyRaw: Bytes, fields: EnvelopeFields, signature: Bytes,
): Promise<{ ok: boolean; code?: string }>;

/** RP 侧：校验登录/撤销断言。challenge 的一次性、TTL、限速、账号状态由调用方负责。 */
export declare function verifyAssertion(args: {
  publicKeyRaw: Bytes; credId: Bytes; rpId: string; origin: string; challenge: Bytes;
  generation: Generation; signature: Bytes; expectKind?: Kind;
}): Promise<{ ok: boolean; code?: string }>;

/** RP 侧：校验注册回传（kind=0x01，challenge := nonce） */
export declare function verifyEnrollment(args: {
  publicKeyRaw: Bytes; credId: Bytes; rpId: string; origin: string; nonce: Bytes;
  generation?: Generation; signature: Bytes;
}): Promise<{ ok: boolean; code?: string }>;

export declare function base32(bytes: Bytes): string;
/** 公钥指纹：base32(SHA-256(pub))[0..8]，按 4-4 分组（如 K7QM-3XPD），仅供人工核对 */
export declare function publicKeyFingerprint(raw32: Bytes): Promise<string>;

export declare class CkxkError extends Error {
  code: string;
  constructor(code: string, message?: string);
}

/* ------------------------------------------------------------------ R-1 / R-2：会话绑定（session.js）
 * 与服务端同一份字节实现：签名字节、令牌形态、路径规范化、等级表都由这里说了算。
 */
export declare const SESSION_TOKEN_SCHEMA: 'ckxk-session/1';
export declare const PROOF_VERSION: 'ckxk-dpop/1';
export declare const SESSION_ERROR: Readonly<Record<string, string>>;
/** 码表分两层：verifyProof 只会返回 thisLayer 里的码；rpLayer 由 RP 的 HTTP 层产生。 */
export declare const ERROR_LAYER: Readonly<{
  thisLayer: Readonly<Record<string, string>>;
  rpLayer: Readonly<Record<string, string>>;
}>;
export declare const ACTION_MIN_AAL: Readonly<Record<string, 0 | 1>>;
export declare const TOKEN_FIELDS: ReadonlyArray<string>;
export declare function minAalFor(action: string): 0 | 1;
export declare function canonicalPath(pathname: string): string;
export declare function serializeToken(token: Record<string, unknown>): string;
export declare function checkTokenShape(token: Record<string, unknown>, opts?: { now?: number }): string | null;
export declare function canonicalProofInput(args: {
  method: string; path: string; body?: string; ts: number; nonce: string; token: string | Record<string, unknown>;
}): Promise<string>;
export declare function verifyProof(args: {
  publicKey?: CryptoKey;
  issuerPublicKey?: CryptoKey;
  tokenSeal?: string;
  proof?: string;
  token: Record<string, unknown>;
  request?: { method: string; path: string; body?: string; ts: number; nonce: string; tokenRaw?: string };
  stores: Record<string, unknown>;
  now?: number;
  skewSeconds?: number;
  minAal?: 0 | 1;
  action?: string;
}): Promise<{ ok: true; aal: 0 | 1; needAal: 0 | 1; action: string } | { ok: false; code: string; needAal?: 0 | 1 }>;
export declare function ceremonyChallenge(args: { sid: string; txDigest: string; presid: string }): Promise<string>;
export declare function newPresid(): string;
export declare function sha256Hex(bytes: Bytes | string): Promise<string>;
export declare function encodeBase64url(bytes: Bytes): string;
export declare function decodeBase64url(text: string): Uint8Array;

/* R-4 v1：高价值操作冷静期 + im-CryptoKey 交易签名门槛（第三方 RP 能力） */
export declare const TX_FIELDS: ReadonlyArray<string>;
export declare const TX_LIMITS: Readonly<Record<string, number>>;
export declare function canonicalTx(input: unknown): Record<string, string> | null;
export declare function txDigestOf(tx: Record<string, string>): Promise<Uint8Array>;
export declare function challengeFromTx(sid: Bytes | string, txDigestBytes: Bytes): Promise<Uint8Array | null>;
export declare const R4_HIGH_VALUE_ACTIONS: ReadonlyArray<string>;
export declare const R4_COOLING_MS_DEFAULT: number;
export declare const R4_TTL_MS_DEFAULT: number;
export declare const R4_STATES: Readonly<Record<string, string>>;
export declare function isR4HighValueAction(action: string): boolean;
export declare function createApprovalLedger(opts?: {
  now?: () => number; coolingMs?: number; ttlMs?: number;
}): {
  request(args: { tx: unknown; accountId?: string }): Promise<{ ok: boolean; code?: string; status?: number; approval?: Record<string, unknown>; cancelToken?: string }>;
  get(args: { id: string; accountId?: string }): { ok: boolean; code?: string; status?: number; approval?: Record<string, unknown> };
  list(args?: { accountId?: string; includeTerminal?: boolean }): Array<Record<string, unknown>>;
  prepareApprove(args: { id: string; accountId?: string }): { ok: boolean; code?: string; status?: number; approval?: Record<string, unknown> };
  approve(args: { id: string; accountId?: string; credId: string }): { ok: boolean; code?: string; status?: number; approval?: Record<string, unknown> };
  prepareExecute(args: { id: string; accountId?: string }): { ok: boolean; code?: string; status?: number; approval?: Record<string, unknown>; readyAt?: number; remainingMs?: number };
  execute(args: { id: string; accountId?: string; credId: string }): { ok: boolean; code?: string; status?: number; approval?: Record<string, unknown> };
  cancel(args: { id: string; accountId?: string; token: string }): { ok: boolean; code?: string; status?: number; approval?: Record<string, unknown> };
  coolingMs: number;
  ttlMs: number;
  stats(): { total: number };
};
