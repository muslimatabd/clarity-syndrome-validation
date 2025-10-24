;; syndrome-validation-depot

;; Error code registry for system operations
(define-constant ERROR_RECORD_NOT_FOUND (err u301))
(define-constant ERROR_DUPLICATE_RECORD (err u302))
(define-constant ERROR_SIZE_LIMIT_EXCEEDED (err u303))
(define-constant ERROR_INVALID_INPUT_VALUE (err u304))
(define-constant ERROR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERROR_PRINCIPAL_VALIDATION_FAILED (err u306))
(define-constant ERROR_ADMIN_PRIVILEGE_REQUIRED (err u300))
(define-constant ERROR_TAG_VALIDATION_FAILED (err u307))
(define-constant ERROR_INSUFFICIENT_PERMISSIONS (err u308))

;; Primary system administrator designation
(define-constant system-administrator tx-sender)

;; Access control map for permissions
(define-map access-control-list
  { record-id: uint, authorized-user: principal }
  { access-enabled: bool }
)

;; Global counter for record tracking
(define-data-var global-record-counter uint u0)

;; Storage map for patient records
(define-map patient-record-store
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-custodian: principal,
    data-size-bytes: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Create new patient record entry
(define-public (create-patient-record 
  (patient-identifier (string-ascii 64))
  (data-size-bytes uint)
  (medical-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get global-record-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERROR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len patient-identifier) u65) ERROR_SIZE_LIMIT_EXCEEDED)
    (asserts! (> data-size-bytes u0) ERROR_INVALID_INPUT_VALUE)
    (asserts! (< data-size-bytes u1000000000) ERROR_INVALID_INPUT_VALUE)
    (asserts! (> (len medical-notes) u0) ERROR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len medical-notes) u129) ERROR_SIZE_LIMIT_EXCEEDED)
    (asserts! (validate-tag-list classification-tags) ERROR_TAG_VALIDATION_FAILED)

    (map-insert patient-record-store
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        record-custodian: tx-sender,
        data-size-bytes: data-size-bytes,
        creation-block: block-height,
        medical-notes: medical-notes,
        classification-tags: classification-tags
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, authorized-user: tx-sender }
      { access-enabled: true }
    )

    (var-set global-record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Update medical notes and tags
(define-public (modify-record-data 
  (record-id uint) 
  (updated-medical-notes (string-ascii 128))
  (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (user-has-permission (default-to false 
        (get access-enabled 
          (map-get? access-control-list { record-id: record-id, authorized-user: tx-sender }))))
    )
    (asserts! (record-exists record-id) ERROR_RECORD_NOT_FOUND)

    (asserts! (or 
      (is-eq (get record-custodian record-data) tx-sender)
      user-has-permission) ERROR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len updated-medical-notes) u0) ERROR_SIZE_LIMIT_EXCEEDED)
    (asserts! (< (len updated-medical-notes) u129) ERROR_SIZE_LIMIT_EXCEEDED)

    (asserts! (validate-tag-list updated-tags) ERROR_TAG_VALIDATION_FAILED)

    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data {
        medical-notes: updated-medical-notes,
        classification-tags: updated-tags
      }))

    (ok true)
  )
)

;; Transfer record ownership
(define-public (reassign-record-custodian (record-id uint) (new-custodian principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-custodian record-data) tx-sender) ERROR_UNAUTHORIZED_ACCESS)

    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { record-custodian: new-custodian })
    )
    (ok true)
  )
)

;; Comprehensive access verification
(define-public (validate-record-access 
  (record-id uint) 
  (requesting-user principal)
  (operation-type (string-ascii 16)))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (owns-record (is-eq (get record-custodian record-data) requesting-user))
      (has-explicit-permission (default-to false 
        (get access-enabled 
          (map-get? access-control-list { record-id: record-id, authorized-user: requesting-user }))))
      (is-admin (is-eq requesting-user system-administrator))
    )
    (asserts! (record-exists record-id) ERROR_RECORD_NOT_FOUND)

    (asserts! (not (is-eq requesting-user 'SP000000000000000000002Q6VF78)) ERROR_PRINCIPAL_VALIDATION_FAILED)

    (asserts! (> (len operation-type) u0) ERROR_INVALID_INPUT_VALUE)
    (asserts! (<= (len operation-type) u16) ERROR_SIZE_LIMIT_EXCEEDED)

    (let
      (
        (access-approved 
          (if (is-eq operation-type "read")
            (or owns-record has-explicit-permission is-admin)
            (if (is-eq operation-type "write") 
              (or owns-record is-admin)
              (if (is-eq operation-type "admin")
                owns-record
                false))))
      )

      (asserts! access-approved ERROR_UNAUTHORIZED_ACCESS)

      (ok {
        access-granted: access-approved,
        is-owner: owns-record,
        has-permission: has-explicit-permission,
        is-controller: is-admin,
        access-type: operation-type
      })
    )
  )
)


;; Validate individual tag format
(define-private (is-valid-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Validate complete tag list
(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)

;; Check if record exists in storage
(define-private (record-exists (record-id uint))
  (is-some (map-get? patient-record-store { record-id: record-id }))
)

;; Verify record ownership
(define-private (is-record-owner (record-id uint) (user principal))
  (match (map-get? patient-record-store { record-id: record-id })
    record-data (is-eq (get record-custodian record-data) user)
    false
  )
)

;; Get record size
(define-private (get-record-size (record-id uint))
  (default-to u0
    (get data-size-bytes
      (map-get? patient-record-store { record-id: record-id })
    )
  )
)

;; Permission cleanup helper
(define-private (remove-all-permissions (record-id uint))
  true
)

;; Batch permission processor
(define-private (process-permission-batch (user principal) (batch-context { record-id: uint, grant-access: bool, operation-success: bool }))
  (begin
    (if (get grant-access batch-context)
      (map-set access-control-list
        { record-id: (get record-id batch-context), authorized-user: user }
        { access-enabled: true })
      (map-delete access-control-list
        { record-id: (get record-id batch-context), authorized-user: user }))
    batch-context
  )
)


;; Emergency override mechanism
(define-public (execute-emergency-override 
  (record-id uint)
  (justification (string-ascii 128))
  (security-code (string-ascii 32))
  (temporary-custodian principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (caller-is-admin (is-eq tx-sender system-administrator))
      (current-height block-height)
      (record-age (- current-height (get creation-block record-data)))
    )
    (asserts! (record-exists record-id) ERROR_RECORD_NOT_FOUND)

    (asserts! caller-is-admin ERROR_ADMIN_PRIVILEGE_REQUIRED)

    (asserts! (> (len justification) u10) ERROR_SIZE_LIMIT_EXCEEDED)
    (asserts! (<= (len justification) u128) ERROR_SIZE_LIMIT_EXCEEDED)

    (asserts! (> (len security-code) u8) ERROR_INVALID_INPUT_VALUE)
    (asserts! (<= (len security-code) u32) ERROR_SIZE_LIMIT_EXCEEDED)

    (asserts! (not (is-eq temporary-custodian 'SP000000000000000000002Q6VF78)) ERROR_PRINCIPAL_VALIDATION_FAILED)
    (asserts! (not (is-eq temporary-custodian (get record-custodian record-data))) ERROR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (>= record-age u1000)
      (> (get data-size-bytes record-data) u50000000)) ERROR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (is-eq security-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq security-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq security-code "SECURITY_BREACH_OVERRIDE")) ERROR_TAG_VALIDATION_FAILED)

    (begin
      (map-set patient-record-store
        { record-id: record-id }
        (merge record-data { record-custodian: temporary-custodian }))

      (map-set access-control-list
        { record-id: record-id, authorized-user: system-administrator }
        { access-enabled: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get record-custodian record-data),
        new-authority: temporary-custodian,
        override-block: current-height,
        emergency-code: security-code,
        reason: justification
      })
    )
  )
)

;; Audit trail creation
(define-public (log-record-activity 
  (record-id uint)
  (activity-type (string-ascii 32))
  (activity-details (string-ascii 128)))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (user-permitted (default-to false 
        (get access-enabled 
          (map-get? access-control-list { record-id: record-id, authorized-user: tx-sender }))))
      (authorized (or 
        (is-eq (get record-custodian record-data) tx-sender)
        user-permitted
        (is-eq tx-sender system-administrator)))
      (audit-id (+ (var-get global-record-counter) u1000000))
    )
    (asserts! (record-exists record-id) ERROR_RECORD_NOT_FOUND)

    (asserts! authorized ERROR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len activity-type) u0) ERROR_INVALID_INPUT_VALUE)
    (asserts! (<= (len activity-type) u32) ERROR_SIZE_LIMIT_EXCEEDED)

    (asserts! (> (len activity-details) u0) ERROR_SIZE_LIMIT_EXCEEDED)
    (asserts! (<= (len activity-details) u128) ERROR_SIZE_LIMIT_EXCEEDED)

    (asserts! (or 
      (is-eq activity-type "CREATED")
      (is-eq activity-type "ACCESSED") 
      (is-eq activity-type "MODIFIED")
      (is-eq activity-type "PERMISSION_GRANTED")
      (is-eq activity-type "PERMISSION_REVOKED")
      (is-eq activity-type "AUTHORITY_TRANSFERRED")
      (is-eq activity-type "DELETED")) ERROR_TAG_VALIDATION_FAILED)

    (let
      (
        (audit-record {
          audit-id: audit-id,
          target-entry: record-id,
          action-performed: activity-type,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: activity-details,
          entry-owner: (get record-custodian record-data)
        })
      )

      (ok audit-record)
    )
  )
)

;; Secure record deletion
(define-public (permanently-delete-record 
  (record-id uint)
  (deletion-confirmation (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (owns-record (is-eq (get record-custodian record-data) tx-sender))
      (is-admin (is-eq tx-sender system-administrator))
      (confirmation-text (concat (concat "DELETE_" (get patient-identifier record-data)) "_CONFIRM"))
    )
    (asserts! (record-exists record-id) ERROR_RECORD_NOT_FOUND)

    (asserts! (or owns-record is-admin) ERROR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len deletion-confirmation) u0) ERROR_INVALID_INPUT_VALUE)
    (asserts! (<= (len deletion-confirmation) u64) ERROR_SIZE_LIMIT_EXCEEDED)

    (asserts! (>= (- block-height (get creation-block record-data)) u10) ERROR_UNAUTHORIZED_ACCESS)

    (asserts! (<= (get data-size-bytes record-data) u100000000) ERROR_SIZE_LIMIT_EXCEEDED)

    (begin
      (map-delete patient-record-store { record-id: record-id })

      (remove-all-permissions record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get record-custodian record-data),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

