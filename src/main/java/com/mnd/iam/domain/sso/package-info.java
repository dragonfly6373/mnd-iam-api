/**
 * Domain {@code sso}: Authorization server, registered clients, signing keys, tokens, revocation, and logout (E03).
 *
 * <p>Slices: {@code api} (controllers), {@code dto}, {@code model} (JPA entities),
 * {@code repository}, {@code service}. Other domains use only this domain's {@code service}
 * contracts and {@code dto} types (CONTEXT §1, ADR-001 D12; enforced by {@code BoundaryTest}).
 */
package com.mnd.iam.domain.sso;
