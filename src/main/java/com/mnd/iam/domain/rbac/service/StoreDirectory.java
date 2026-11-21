package com.mnd.iam.domain.rbac.service;

/**
 * Port for validating the scalar store references of store roles (store-api {@code IamStoreDirectory}).
 * Backed by the local store directory that store-api pushes to (ADR-003); IAM never calls store-api.
 */
public interface StoreDirectory {

  /** True only for a store the directory knows as active. Blank and unknown ids are never active. */
  boolean isActiveStore(String storeId);
}
