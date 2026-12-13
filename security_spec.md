# Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. **Strict Ownership of User Profiles (`/users/{userId}`)**: Only an authenticated, email-verified user (`request.auth.uid == userId && request.auth.token.email_verified == true`) can read or write their own profile document. `list` queries are disabled completely to prevent PII scraping.
2. **Lifetime Single-Use Keys (`/redeemedKeys/{keyHash}`)**: Every document ID must be a 64-char lowercase hex SHA-256 hash. A redeemed key document can only be created once (`!exists(...)`), must bind `redeemedByUid == request.auth.uid` and server timestamp `redeemedAt == request.time`, and can **never** be listed, updated, or deleted (`allow list, update, delete: if false`).
3. **Anti-Tampering Key Activation**: Activating a paid tier on `/users/{userId}` requires an explicit `keyHash` that is either newly created in the same atomic batch (`existsAfter(/databases/$(database)/documents/redeemedKeys/$(incoming().lastKeyHash))`) or untouched when editing non-tier profile fields.

## 2. Dirty Dozen Attack Payloads (All Must Yield `PERMISSION_DENIED`)
1. Unauthenticated read of `/users/uid1`.
2. Authenticated user `uid2` attempting `get` or `list` on `/users/uid1`.
3. Creating `/users/uid1` with mismatched `uid: "uid2"`.
4. Creating `/users/uid1` with an unverified email token (`email_verified: false`).
5. Creating `/users/uid1` with an unrequested shadow field `isAdmin: true`.
6. Self-upgrading `/users/uid1` to `tierId: "pro-max"` without an atomic `/redeemedKeys/{keyHash}` record.
7. Updating `/users/uid1` with spoofed `uid` or `createdAt` overwrite.
8. Injecting a >128-char document ID or invalid path chars into `/users/{badId}` or `/redeemedKeys/{badHash}`.
9. Attempting to overwrite (`update`) an already-redeemed `/redeemedKeys/{keyHash}` document.
10. Attempting to `delete` `/redeemedKeys/{keyHash}` to reuse a key.
11. Attempting `list` on `/redeemedKeys` to harvest redeemed key hashes.
12. Submitting `/redeemedKeys/{keyHash}` with client-forged `redeemedAt` != `request.time` or mismatched `keyHash != pathVar`.
