// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

/**
 * In-memory event bus. This is the seam for the future realtime gateway
 * (Flori plans an MQTT-based gateway upstream); until then, subscribers can
 * only be in-process consumers. Everything the gateway would broadcast —
 * session creation/revocation, ID-Cert issuance, resource changes — is
 * published here, so attaching a transport later should not require
 * rewriting business logic.
 */

export type CacophonyEvent =
  | { kind: "session.created"; fid: string; sessionId: string | null }
  | { kind: "session.idcert.bound"; fid: string; sessionId: string; serial: string }
  | { kind: "session.revoked"; fid: string; sessionId: string | null }
  | { kind: "idcert.issued"; fid: string; serial: string; sessionId: string }
  | { kind: "idcert.renewed"; fid: string; serial: string; sessionId: string }
  | { kind: "idcert.revoked"; fid: string; serial: string; sessionId: string; revokedSessions: number }
  | { kind: "resource.created"; fid: string; rid: string; size: number }
  | { kind: "resource.modified"; fid: string; rid: string }
  | { kind: "resource.deleted"; fid: string; rid: string }
  | { kind: "auth.login.succeeded"; fid: string }
  | { kind: "auth.login.failed"; fid: string }
  | { kind: "auth.logout"; fid: string }
  | { kind: "auth.upstream.redirect"; fid: string }
  | { kind: "auth.upstream.provisioned"; fid: string }
  | { kind: "oidc.code.exchanged"; fid: string; clientId: string }
  | { kind: "device.grant.requested"; clientId: string }
  | { kind: "device.grant.approved"; fid: string }
  | { kind: "device.grant.denied"; fid: string }
  | { kind: "device.token.issued"; fid: string; clientId: string }
  | { kind: "migration.redirect.requested"; fid: string; targetFid: string }
  | { kind: "migration.redirect.removed"; fid: string; targetFid: string }
  | { kind: "migration.redirect.extern.confirmed"; fid: string; sourceFid: string }
  | { kind: "migration.redirect.extern.withdrawn"; fid: string; sourceFid: string }
  | { kind: "migration.redirect.followed"; fid: string; targetFid: string }
  | { kind: "keytrial.completed.local"; fid: string; serialNumber: number }
  | { kind: "account.deleted"; fid: string }
  | { kind: "migration.export.delivered"; fid: string; resources: number }
  | { kind: "migration.import.completed"; fid: string; resources: number; skipped: number };

type Listener = (event: CacophonyEvent) => void;

export class EventBus {
  private listeners = new Set<Listener>();

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  publish(event: CacophonyEvent): void {
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch (error) {
        console.error("[events] listener failed:", error);
      }
    }
  }
}
