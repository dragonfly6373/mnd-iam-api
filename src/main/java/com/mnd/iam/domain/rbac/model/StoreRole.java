package com.mnd.iam.domain.rbac.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * A role defined by one store (store-api ADR-028 §3.2). Its id is what assignment rows reference.
 * {@code store_id} is a scalar reference validated through the store directory (ADR-003).
 */
@Entity
@Table(name = "store_role")
public class StoreRole extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "store_id", nullable = false, updatable = false, columnDefinition = "text")
  private String storeId;

  @Column(nullable = false, updatable = false, columnDefinition = "text")
  private String code;

  @Column(nullable = false, columnDefinition = "text")
  private String name;

  @Column(columnDefinition = "text")
  private String description;

  @Column(name = "created_by", updatable = false, columnDefinition = "text")
  private String createdBy;

  protected StoreRole() {}

  public StoreRole(String id, String storeId, String code, String name, String description, String createdBy) {
    this.id = id;
    this.storeId = storeId;
    this.code = code;
    this.name = name;
    this.description = description;
    this.createdBy = createdBy;
  }

  public String getId() {
    return id;
  }

  public String getStoreId() {
    return storeId;
  }

  public String getCode() {
    return code;
  }

  public String getName() {
    return name;
  }

  public void setName(String name) {
    this.name = name;
  }

  public String getDescription() {
    return description;
  }

  public void setDescription(String description) {
    this.description = description;
  }

  public String getCreatedBy() {
    return createdBy;
  }
}
