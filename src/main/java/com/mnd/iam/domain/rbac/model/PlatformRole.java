package com.mnd.iam.domain.rbac.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** A platform role (store-api ADR-036 D3), never tied to a store. */
@Entity
@Table(name = "platform_role")
public class PlatformRole extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(nullable = false, updatable = false, columnDefinition = "text")
  private String code;

  @Column(nullable = false, columnDefinition = "text")
  private String name;

  @Column(columnDefinition = "text")
  private String description;

  protected PlatformRole() {}

  public PlatformRole(String id, String code, String name, String description) {
    this.id = id;
    this.code = code;
    this.name = name;
    this.description = description;
  }

  public String getId() {
    return id;
  }

  public String getCode() {
    return code;
  }

  public String getName() {
    return name;
  }

  public String getDescription() {
    return description;
  }
}
