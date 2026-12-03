package com.mnd.iam.common.ratelimit;

import java.time.Duration;
import java.util.List;
import org.springframework.util.AntPathMatcher;

/** One limit: {@code limit} hits per {@code window} per address on the listed methods and path patterns. */
public record RateLimitRule(String name, List<String> methods, List<String> paths, int limit, Duration window,
    boolean oauthErrorBody) {

  boolean matches(String method, String path, AntPathMatcher matcher) {
    return methods.contains(method) && paths.stream().anyMatch(pattern -> matcher.match(pattern, path));
  }
}
