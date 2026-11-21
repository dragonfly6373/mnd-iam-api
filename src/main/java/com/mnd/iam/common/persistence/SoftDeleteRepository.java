package com.mnd.iam.common.persistence;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.repository.NoRepositoryBean;

/** Repository base with the active (not soft-deleted) reads every domain needs. */
@NoRepositoryBean
public interface SoftDeleteRepository<T extends SoftDeletable, ID> extends JpaRepository<T, ID> {

  Optional<T> findByIdAndDeletedAtIsNull(ID id);

  List<T> findAllByDeletedAtIsNull();
}
