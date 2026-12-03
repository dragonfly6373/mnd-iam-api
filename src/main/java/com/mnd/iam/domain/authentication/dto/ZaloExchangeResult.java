package com.mnd.iam.domain.authentication.dto;

/**
 * What a Mini App exchange resolved: the IAM identity, and whether the phone the caller proved through Zalo belongs to
 * another active account the caller may link to (ADR-049 D3/D4). {@code phoneToken} says a phone token was processed.
 */
public record ZaloExchangeResult(String identityId, boolean phoneProcessed, boolean accountLinkAvailable) {}
