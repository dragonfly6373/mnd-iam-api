-- mnd-iam-api V007: store directory (E01-T03, ADR-003).
-- The stores IAM may hold roles for. store-api pushes lifecycle changes here (ADR-003 D0, D1-B);
-- IAM never calls store-api. A change applies only if it is newer than source_changed_at (D3).
-- No soft delete: a deactivated store is a status. store_id is store-api's id (text, opaque).
-- Forward-only: never edit this file once applied; add a new migration instead.

CREATE TABLE store_directory (
    store_id text NOT NULL,
    status text NOT NULL,
    source_changed_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT "PK_store_directory" PRIMARY KEY (store_id),
    CONSTRAINT "CK_store_directory_status" CHECK (status IN ('active', 'deactivated')),
    CONSTRAINT "CK_store_directory_store_id_length" CHECK (char_length(store_id) BETWEEN 1 AND 255)
);
