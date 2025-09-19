;; title: identity-registry
;; Decentralized registry for verified digital identities and DIDs
;; Self-sovereign identity management system

;; Error codes
(define-constant ERR-UNAUTHORIZED (err u500))
(define-constant ERR-IDENTITY-EXISTS (err u501))
(define-constant ERR-IDENTITY-NOT-FOUND (err u502))
(define-constant ERR-INVALID-SIGNATURE (err u503))
(define-constant ERR-INVALID-DID (err u504))
(define-constant ERR-VERIFICATION-FAILED (err u505))
(define-constant ERR-INVALID-METHOD (err u506))

;; Identity status constants
(define-constant STATUS-ACTIVE u1)
(define-constant STATUS-SUSPENDED u2)
(define-constant STATUS-REVOKED u3)
(define-constant STATUS-PENDING u4)

;; Verification method types
(define-constant VERIFICATION-KEY u1)
(define-constant VERIFICATION-BIOMETRIC u2)
(define-constant VERIFICATION-SOCIAL u3)
(define-constant VERIFICATION-DOCUMENT u4)

;; Contract owner
(define-data-var contract-owner principal tx-sender)

;; Global counters
(define-data-var next-did-id uint u1)
(define-data-var total-identities uint u0)

;; Identity registry - core identity storage
(define-map identity-registry
  { did: (string-ascii 64) }
  {
    owner: principal,
    public-key: (buff 65),
    created-at: uint,
    updated-at: uint,
    status: uint,
    metadata-hash: (buff 32),
    verification-score: uint
  }
)

;; DID documents - full identity documents
(define-map did-documents
  { did: (string-ascii 64) }
  {
    context: (string-ascii 100),
    verification-methods: (list 10 (string-ascii 100)),
    authentication: (list 5 (string-ascii 100)),
    service-endpoints: (list 5 (string-ascii 200)),
    controller: (string-ascii 64)
  }
)

;; Verification methods for each identity
(define-map verification-methods
  { did: (string-ascii 64), method-id: (string-ascii 50) }
  {
    method-type: uint,
    public-key: (buff 65),
    created-at: uint,
    verified: bool,
    verification-data: (string-ascii 200)
  }
)

;; Identity relationships and connections
(define-map identity-connections
  { from-did: (string-ascii 64), to-did: (string-ascii 64) }
  {
    connection-type: (string-ascii 30),
    established-at: uint,
    trust-level: uint,
    mutual: bool
  }
)

;; Identity attestations and endorsements
(define-map identity-attestations
  { subject-did: (string-ascii 64), attester-did: (string-ascii 64) }
  {
    attestation-type: (string-ascii 50),
    claim-hash: (buff 32),
    attestation-data: (string-ascii 300),
    created-at: uint,
    expires-at: uint,
    revoked: bool
  }
)

;; Identity resolution history
(define-map resolution-log
  { did: (string-ascii 64), timestamp: uint }
  {
    resolver: principal,
    resolution-type: (string-ascii 20),
    success: bool
  }
)

;; Principal to DID mapping
(define-map principal-to-did
  { owner: principal }
  { primary-did: (string-ascii 64) }
)

;; Helper functions
(define-private (generate-did (owner principal))
  (let (
    (did-id (var-get next-did-id))
    (did-string (concat "did:stacks:" (int-to-ascii did-id)))
  )
    (var-set next-did-id (+ did-id u1))
    did-string
  )
)

(define-private (is-did-owner (did (string-ascii 64)) (caller principal))
  (match (map-get? identity-registry { did: did })
    identity-data (is-eq (get owner identity-data) caller)
    false
  )
)

(define-private (is-identity-active (did (string-ascii 64)))
  (match (map-get? identity-registry { did: did })
    identity-data (is-eq (get status identity-data) STATUS-ACTIVE)
    false
  )
)

(define-private (calculate-verification-score (did (string-ascii 64)))
  ;; Simple scoring based on verification methods and attestations
  (let (
    (base-score u100)
    ;; Add points for various verification methods
    (method-bonus u0) ;; Would calculate based on verification methods
    ;; Add points for attestations
    (attestation-bonus u0) ;; Would calculate based on attestations
  )
    (+ base-score method-bonus attestation-bonus)
  )
)

;; Public functions

;; Create new decentralized identity
(define-public (create-identity (public-key (buff 65)) (metadata-hash (buff 32)))
  (let (
    (new-did (generate-did tx-sender))
    (verification-score (calculate-verification-score new-did))
  )
    ;; Check if user already has a primary DID
    (asserts! (is-none (map-get? principal-to-did { owner: tx-sender })) ERR-IDENTITY-EXISTS)
    
    ;; Create identity registry entry
    (map-set identity-registry
      { did: new-did }
      {
        owner: tx-sender,
        public-key: public-key,
        created-at: block-height,
        updated-at: block-height,
        status: STATUS-ACTIVE,
        metadata-hash: metadata-hash,
        verification-score: verification-score
      }
    )
    
    ;; Create DID document
    (map-set did-documents
      { did: new-did }
      {
        context: "https://www.w3.org/ns/did/v1",
        verification-methods: (list),
        authentication: (list),
        service-endpoints: (list),
        controller: new-did
      }
    )
    
    ;; Set as primary DID for the principal
    (map-set principal-to-did
      { owner: tx-sender }
      { primary-did: new-did }
    )
    
    ;; Update total identities counter
    (var-set total-identities (+ (var-get total-identities) u1))
    
    ;; Log creation
    (map-set resolution-log
      { did: new-did, timestamp: block-height }
      {
        resolver: tx-sender,
        resolution-type: "creation",
        success: true
      }
    )
    
    (ok new-did)
  )
)

;; Update identity information
(define-public (update-identity (did (string-ascii 64)) (metadata-hash (buff 32)) (new-public-key (buff 65)))
  (begin
    (asserts! (is-did-owner did tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-identity-active did) ERR-IDENTITY-NOT-FOUND)
    
    (match (map-get? identity-registry { did: did })
      identity-data
      (begin
        (map-set identity-registry
          { did: did }
          (merge identity-data {
            public-key: new-public-key,
            updated-at: block-height,
            metadata-hash: metadata-hash,
            verification-score: (calculate-verification-score did)
          })
        )
        
        ;; Log update
        (map-set resolution-log
          { did: did, timestamp: block-height }
          {
            resolver: tx-sender,
            resolution-type: "update",
            success: true
          }
        )
        
        (ok true)
      )
      ERR-IDENTITY-NOT-FOUND
    )
  )
)

;; Add verification method to identity
(define-public (add-verification-method (did (string-ascii 64)) (method-id (string-ascii 50)) (method-type uint) (method-public-key (buff 65)) (verification-data (string-ascii 200)))
  (begin
    (asserts! (is-did-owner did tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-identity-active did) ERR-IDENTITY-NOT-FOUND)
    (asserts! (and (>= method-type VERIFICATION-KEY) (<= method-type VERIFICATION-DOCUMENT)) ERR-INVALID-METHOD)
    
    ;; Add verification method
    (map-set verification-methods
      { did: did, method-id: method-id }
      {
        method-type: method-type,
        public-key: method-public-key,
        created-at: block-height,
        verified: false,
        verification-data: verification-data
      }
    )
    
    (ok true)
  )
)

;; Verify a verification method
(define-public (verify-method (did (string-ascii 64)) (method-id (string-ascii 50)))
  (begin
    ;; Only contract owner can verify methods initially
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-UNAUTHORIZED)
    
    (match (map-get? verification-methods { did: did, method-id: method-id })
      method-data
      (begin
        (map-set verification-methods
          { did: did, method-id: method-id }
          (merge method-data { verified: true })
        )
        (ok true)
      )
      ERR-IDENTITY-NOT-FOUND
    )
  )
)

;; Create connection between identities
(define-public (create-connection (target-did (string-ascii 64)) (connection-type (string-ascii 30)) (trust-level uint))
  (let (
    (caller-did-result (map-get? principal-to-did { owner: tx-sender }))
  )
    (match caller-did-result
      caller-did-data
      (let ((caller-did (get primary-did caller-did-data)))
        (asserts! (is-identity-active caller-did) ERR-IDENTITY-NOT-FOUND)
        (asserts! (is-identity-active target-did) ERR-IDENTITY-NOT-FOUND)
        (asserts! (not (is-eq caller-did target-did)) ERR-INVALID-DID)
        
        ;; Create connection
        (map-set identity-connections
          { from-did: caller-did, to-did: target-did }
          {
            connection-type: connection-type,
            established-at: block-height,
            trust-level: trust-level,
            mutual: false
          }
        )
        
        (ok true)
      )
      ERR-IDENTITY-NOT-FOUND
    )
  )
)

;; Create attestation for another identity
(define-public (create-attestation (subject-did (string-ascii 64)) (attestation-type (string-ascii 50)) (claim-hash (buff 32)) (attestation-data (string-ascii 300)) (validity-period uint))
  (let (
    (attester-did-result (map-get? principal-to-did { owner: tx-sender }))
    (expires-at (+ block-height validity-period))
  )
    (match attester-did-result
      attester-did-data
      (let ((attester-did (get primary-did attester-did-data)))
        (asserts! (is-identity-active attester-did) ERR-IDENTITY-NOT-FOUND)
        (asserts! (is-identity-active subject-did) ERR-IDENTITY-NOT-FOUND)
        
        ;; Create attestation
        (map-set identity-attestations
          { subject-did: subject-did, attester-did: attester-did }
          {
            attestation-type: attestation-type,
            claim-hash: claim-hash,
            attestation-data: attestation-data,
            created-at: block-height,
            expires-at: expires-at,
            revoked: false
          }
        )
        
        (ok true)
      )
      ERR-IDENTITY-NOT-FOUND
    )
  )
)

;; Suspend identity (admin only)
(define-public (suspend-identity (did (string-ascii 64)) (reason (string-ascii 100)))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-UNAUTHORIZED)
    
    (match (map-get? identity-registry { did: did })
      identity-data
      (begin
        (map-set identity-registry
          { did: did }
          (merge identity-data { status: STATUS-SUSPENDED })
        )
        (ok true)
      )
      ERR-IDENTITY-NOT-FOUND
    )
  )
)

;; Read-only functions

;; Resolve DID to get identity information
(define-read-only (resolve-identity (did (string-ascii 64)))
  (map-get? identity-registry { did: did })
)

;; Get DID document
(define-read-only (get-did-document (did (string-ascii 64)))
  (map-get? did-documents { did: did })
)

;; Get verification method
(define-read-only (get-verification-method (did (string-ascii 64)) (method-id (string-ascii 50)))
  (map-get? verification-methods { did: did, method-id: method-id })
)

;; Get identity connections
(define-read-only (get-connection (from-did (string-ascii 64)) (to-did (string-ascii 64)))
  (map-get? identity-connections { from-did: from-did, to-did: to-did })
)

;; Get attestation
(define-read-only (get-attestation (subject-did (string-ascii 64)) (attester-did (string-ascii 64)))
  (map-get? identity-attestations { subject-did: subject-did, attester-did: attester-did })
)

;; Get primary DID for principal
(define-read-only (get-primary-did (owner principal))
  (map-get? principal-to-did { owner: owner })
)

;; Get total number of identities
(define-read-only (get-total-identities)
  (var-get total-identities)
)

;; Check if identity is active
(define-read-only (is-active-identity (did (string-ascii 64)))
  (is-identity-active did)
)

;; Get verification score
(define-read-only (get-verification-score (did (string-ascii 64)))
  (match (map-get? identity-registry { did: did })
    identity-data (get verification-score identity-data)
    u0
  )
)
