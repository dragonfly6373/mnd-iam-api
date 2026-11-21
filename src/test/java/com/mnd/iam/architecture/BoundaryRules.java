package com.mnd.iam.architecture;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.core.domain.Dependency;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.JavaParameterizedType;
import com.tngtech.archunit.core.domain.JavaType;
import com.tngtech.archunit.core.domain.JavaWildcardType;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The package boundaries of CONTEXT §1 and ADR-001 D12, for a base package laid out as
 * {@code <base>.common}, {@code <base>.health}, and {@code <base>.domain.<name>.(api|dto|model|repository|service)}.
 * Parameterized by the base package so {@code BoundaryTest} can prove each rule against fixtures.
 */
final class BoundaryRules {

  static final String ENTITY = "jakarta.persistence.Entity";

  private BoundaryRules() {}

  static List<ArchRule> all(String base) {
    return List.of(
        controllersDoNotUseRepositories(base),
        domainsDoNotUseForeignRepositoriesOrModels(base),
        dtosDoNotDependOnModels(base),
        commonDoesNotDependOnDomains(base),
        healthDoesNotDependOnDomains(base),
        apisDoNotReturnEntities(base));
  }

  /** Controllers handle HTTP and DTOs; services own persistence access. */
  static ArchRule controllersDoNotUseRepositories(String base) {
    return noClasses().that().resideInAPackage(base + ".domain.*.api..")
        .should().dependOnClassesThat().resideInAPackage(base + ".domain.*.repository..")
        .as("controllers do not use repositories")
        .allowEmptyShould(true);
  }

  /** Cross-domain work goes through the owning domain's service contracts and DTOs. */
  static ArchRule domainsDoNotUseForeignRepositoriesOrModels(String base) {
    return noClasses().that().resideInAPackage(base + "..")
        .should(useAnotherDomainsRepositoryOrModel(base))
        .as("no class uses another domain's repository or model")
        .allowEmptyShould(true);
  }

  /** DTOs never embed JPA entities. */
  static ArchRule dtosDoNotDependOnModels(String base) {
    return noClasses().that().resideInAPackage(base + ".domain.*.dto..")
        .should().dependOnClassesThat().resideInAPackage(base + ".domain.*.model..")
        .as("DTOs do not depend on models")
        .allowEmptyShould(true);
  }

  /** {@code common} stays infrastructure-only. */
  static ArchRule commonDoesNotDependOnDomains(String base) {
    return noClasses().that().resideInAPackage(base + ".common..")
        .should().dependOnClassesThat().resideInAPackage(base + ".domain..")
        .as("common does not depend on domains")
        .allowEmptyShould(true);
  }

  /** Health probes stay independent of domain services. */
  static ArchRule healthDoesNotDependOnDomains(String base) {
    return noClasses().that().resideInAPackage(base + ".health..")
        .should().dependOnClassesThat().resideInAPackage(base + ".domain..")
        .as("health does not depend on domains")
        .allowEmptyShould(true);
  }

  /** Public APIs never return JPA entities, also not inside a generic type. */
  static ArchRule apisDoNotReturnEntities(String base) {
    return methods().that().areDeclaredInClassesThat().resideInAPackage(base + ".domain.*.api..")
        .and().arePublic()
        .should(notReturnAnEntity())
        .as("API methods do not return JPA entities")
        .allowEmptyShould(true);
  }

  private static ArchCondition<JavaClass> useAnotherDomainsRepositoryOrModel(String base) {
    Pattern slice = Pattern.compile(Pattern.quote(base) + "\\.domain\\.([^.]+)\\.(repository|model)(\\..*)?");
    Pattern owner = Pattern.compile(Pattern.quote(base) + "\\.domain\\.([^.]+)(\\..*)?");
    return new ArchCondition<>("use another domain's repository or model") {
      @Override
      public void check(JavaClass origin, ConditionEvents events) {
        Optional<String> originDomain = domainOf(owner, origin.getPackageName());
        for (Dependency dependency : origin.getDirectDependenciesFromSelf()) {
          Matcher target = slice.matcher(dependency.getTargetClass().getPackageName());
          if (target.matches() && !originDomain.map(target.group(1)::equals).orElse(false)) {
            events.add(SimpleConditionEvent.satisfied(origin, dependency.getDescription()));
          }
        }
      }
    };
  }

  private static Optional<String> domainOf(Pattern owner, String packageName) {
    Matcher matcher = owner.matcher(packageName);
    return matcher.matches() ? Optional.of(matcher.group(1)) : Optional.empty();
  }

  private static ArchCondition<JavaMethod> notReturnAnEntity() {
    return new ArchCondition<>("not return a JPA entity") {
      @Override
      public void check(JavaMethod method, ConditionEvents events) {
        if (mentionsEntity(method.getReturnType())) {
          events.add(SimpleConditionEvent.violated(method,
              method.getFullName() + " returns a JPA entity"));
        }
      }
    };
  }

  private static boolean mentionsEntity(JavaType type) {
    if (type instanceof JavaParameterizedType parameterized) {
      return mentionsEntity(parameterized.toErasure())
          || parameterized.getActualTypeArguments().stream().anyMatch(BoundaryRules::mentionsEntity);
    }
    if (type instanceof JavaWildcardType wildcard) {
      return wildcard.getUpperBounds().stream().anyMatch(BoundaryRules::mentionsEntity);
    }
    JavaClass erasure = type.toErasure();
    if (erasure.isArray()) {
      return mentionsEntity(erasure.getComponentType());
    }
    return erasure.isAnnotatedWith(ENTITY);
  }
}
