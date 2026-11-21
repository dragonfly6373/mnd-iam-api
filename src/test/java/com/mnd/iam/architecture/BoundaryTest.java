package com.mnd.iam.architecture;

import static org.assertj.core.api.Assertions.assertThat;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.EvaluationResult;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Enforces CONTEXT §1 package boundaries on the production code, and proves each rule with a
 * fixture that must pass ({@code com.mnd.archfixture.good}) and one that must fail
 * ({@code com.mnd.archfixture.bad}). Fixtures live outside {@code com.mnd.iam} so component and
 * entity scanning never sees them.
 */
class BoundaryTest {

  private static final String MAIN = "com.mnd.iam";
  private static final String GOOD = "com.mnd.archfixture.good";
  private static final String BAD = "com.mnd.archfixture.bad";

  private static final JavaClasses PRODUCTION = new ClassFileImporter()
      .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
      .importPackages(MAIN);
  private static final JavaClasses FIXTURES = new ClassFileImporter()
      .importPackages("com.mnd.archfixture");

  static Stream<String> ruleNames() {
    return BoundaryRules.all(MAIN).stream().map(ArchRule::getDescription);
  }

  @Test
  void productionCodeKeepsEveryBoundary() {
    assertThat(PRODUCTION.contain("com.mnd.iam.Application")).isTrue();
    for (ArchRule rule : BoundaryRules.all(MAIN)) {
      rule.check(PRODUCTION);
    }
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("ruleNames")
  void eachRuleAcceptsTheGoodFixtureAndRejectsTheBadOne(String description) {
    assertThat(rule(GOOD, description).evaluate(FIXTURES).hasViolation())
        .as("good fixture passes: " + description).isFalse();
    EvaluationResult bad = rule(BAD, description).evaluate(FIXTURES);
    assertThat(bad.hasViolation()).as("bad fixture fails: " + description).isTrue();
  }

  private static ArchRule rule(String base, String description) {
    List<ArchRule> rules = BoundaryRules.all(base);
    return rules.stream().filter(r -> r.getDescription().equals(description)).findFirst()
        .orElseThrow();
  }
}
