package dev.mydatarelay.relay.verify;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * 전송요구 검증의 순수 로직. DB 조회 결과(스냅샷)를 받아 판정만 한다.
 * 서명·인증서 검증은 앞단(mTLS 필터)이 끝낸 뒤 agentId를 넘긴다고 가정한다.
 * 호출 한도와 nonce 중복은 상태가 필요해서 호출하는 쪽이 계산해 넘긴다.
 */
public class TransferRequestVerifier {

    public record Delegation(UUID id, UUID agentId, String providerId,
                             Set<String> fields, Instant expiresAt, Instant revokedAt) {
    }

    public record Request(UUID agentId, String providerId, Set<String> fields) {
    }

    public record Context(boolean nonceAlreadyUsed, boolean overRateLimit) {
    }

    /** delegation이 null이면 존재하지 않는 위임. agreedFields는 사전협의로 허용된 항목. */
    public VerificationResult verify(Delegation delegation, Request request,
                                     Set<String> agreedFields, Context ctx, Instant now) {
        if (delegation == null) return VerificationResult.rejected(RejectReason.DELEGATION_NOT_FOUND);
        if (!delegation.agentId().equals(request.agentId()))
            return VerificationResult.rejected(RejectReason.DELEGATION_OTHER_AGENT);
        if (delegation.revokedAt() != null && !delegation.revokedAt().isAfter(now))
            return VerificationResult.rejected(RejectReason.DELEGATION_REVOKED);
        if (!delegation.expiresAt().isAfter(now))
            return VerificationResult.rejected(RejectReason.DELEGATION_EXPIRED);
        if (!delegation.providerId().equals(request.providerId()))
            return VerificationResult.rejected(RejectReason.PROVIDER_MISMATCH);
        if (request.fields().isEmpty()) return VerificationResult.rejected(RejectReason.NO_FIELDS);
        if (!delegation.fields().containsAll(request.fields()))
            return VerificationResult.rejected(RejectReason.FIELD_NOT_DELEGATED);
        if (!agreedFields.containsAll(request.fields()))
            return VerificationResult.rejected(RejectReason.FIELD_NOT_AGREED);
        if (ctx.nonceAlreadyUsed()) return VerificationResult.rejected(RejectReason.DUPLICATE_NONCE);
        if (ctx.overRateLimit()) return VerificationResult.rejected(RejectReason.RATE_LIMITED);
        return VerificationResult.accepted();
    }
}
