package dev.mydatarelay.relay.verify;

import static org.assertj.core.api.Assertions.assertThat;

import dev.mydatarelay.relay.verify.TransferRequestVerifier.Context;
import dev.mydatarelay.relay.verify.TransferRequestVerifier.Delegation;
import dev.mydatarelay.relay.verify.TransferRequestVerifier.Request;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class TransferRequestVerifierTest {
    private final TransferRequestVerifier verifier = new TransferRequestVerifier();
    private final Instant now = Instant.parse("2027-01-01T00:00:00Z");
    private final UUID agent = UUID.randomUUID();
    private final Context fresh = new Context(false, false);
    private final Set<String> agreed = Set.of("balance", "holdings", "name");

    private Delegation delegation(Instant expires, Instant revoked) {
        return new Delegation(UUID.randomUUID(), agent, "sec-a", Set.of("balance", "holdings"), expires, revoked);
    }

    private Request req(Set<String> fields) {
        return new Request(agent, "sec-a", fields);
    }

    @Test
    void acceptsRequestInsideDelegationAndAgreement() {
        var d = delegation(now.plusSeconds(60), null);
        assertThat(verifier.verify(d, req(Set.of("balance")), agreed, fresh, now).ok()).isTrue();
    }

    @Test
    void rejectsMissingDelegation() {
        assertThat(verifier.verify(null, req(Set.of("balance")), agreed, fresh, now).reason())
                .isEqualTo(RejectReason.DELEGATION_NOT_FOUND);
    }

    @Test
    void rejectsOtherAgentsDelegation() {
        var d = delegation(now.plusSeconds(60), null);
        var other = new Request(UUID.randomUUID(), "sec-a", Set.of("balance"));
        assertThat(verifier.verify(d, other, agreed, fresh, now).reason())
                .isEqualTo(RejectReason.DELEGATION_OTHER_AGENT);
    }

    @Test
    void rejectsRevokedAndExpired() {
        assertThat(verifier.verify(delegation(now.plusSeconds(60), now), req(Set.of("balance")), agreed, fresh, now).reason())
                .isEqualTo(RejectReason.DELEGATION_REVOKED);
        assertThat(verifier.verify(delegation(now, null), req(Set.of("balance")), agreed, fresh, now).reason())
                .isEqualTo(RejectReason.DELEGATION_EXPIRED);
    }

    @Test
    void rejectsFieldOutsideDelegation() {
        var d = delegation(now.plusSeconds(60), null);
        assertThat(verifier.verify(d, req(Set.of("name")), agreed, fresh, now).reason())
                .isEqualTo(RejectReason.FIELD_NOT_DELEGATED);
    }

    @Test
    void rejectsFieldOutsideAgreement() {
        var d = delegation(now.plusSeconds(60), null);
        assertThat(verifier.verify(d, req(Set.of("holdings")), Set.of("balance"), fresh, now).reason())
                .isEqualTo(RejectReason.FIELD_NOT_AGREED);
    }

    @Test
    void rejectsWrongProviderEmptyFieldsReplayAndRateLimit() {
        var d = delegation(now.plusSeconds(60), null);
        assertThat(verifier.verify(d, new Request(agent, "pub-b", Set.of("balance")), agreed, fresh, now).reason())
                .isEqualTo(RejectReason.PROVIDER_MISMATCH);
        assertThat(verifier.verify(d, req(Set.of()), agreed, fresh, now).reason()).isEqualTo(RejectReason.NO_FIELDS);
        assertThat(verifier.verify(d, req(Set.of("balance")), agreed, new Context(true, false), now).reason())
                .isEqualTo(RejectReason.DUPLICATE_NONCE);
        assertThat(verifier.verify(d, req(Set.of("balance")), agreed, new Context(false, true), now).reason())
                .isEqualTo(RejectReason.RATE_LIMITED);
    }
}
