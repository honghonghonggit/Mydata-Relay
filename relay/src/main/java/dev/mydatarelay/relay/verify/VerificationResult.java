package dev.mydatarelay.relay.verify;

public record VerificationResult(boolean ok, RejectReason reason) {
    public static VerificationResult accepted() {
        return new VerificationResult(true, null);
    }

    public static VerificationResult rejected(RejectReason reason) {
        return new VerificationResult(false, reason);
    }
}
