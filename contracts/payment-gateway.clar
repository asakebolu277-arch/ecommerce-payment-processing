;; E-commerce Payment Gateway Contract
;; Manages transactions, fraud detection, chargebacks, and reconciliation

;; Error codes
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-TRANSACTION-NOT-FOUND (err u101))
(define-constant ERR-INSUFFICIENT-FUNDS (err u102))
(define-constant ERR-INVALID-AMOUNT (err u103))
(define-constant ERR-TRANSACTION-FAILED (err u104))
(define-constant ERR-FRAUD-DETECTED (err u105))
(define-constant ERR-CHARGEBACK-EXISTS (err u106))
(define-constant ERR-INVALID-STATUS (err u107))

;; Contract owner
(define-constant CONTRACT-OWNER tx-sender)

;; Transaction status
(define-constant STATUS-PENDING u1)
(define-constant STATUS-AUTHORIZED u2)
(define-constant STATUS-CAPTURED u3)
(define-constant STATUS-SETTLED u4)
(define-constant STATUS-FAILED u5)
(define-constant STATUS-REFUNDED u6)
(define-constant STATUS-DISPUTED u7)

;; Fraud risk levels
(define-constant RISK-LOW u1)
(define-constant RISK-MEDIUM u2)
(define-constant RISK-HIGH u3)
(define-constant RISK-CRITICAL u4)

;; Chargeback status
(define-constant CHARGEBACK-INITIATED u1)
(define-constant CHARGEBACK-UNDER-REVIEW u2)
(define-constant CHARGEBACK-RESOLVED u3)
(define-constant CHARGEBACK-LOST u4)

;; Data variables
(define-data-var transaction-counter uint u0)
(define-data-var chargeback-counter uint u0)
(define-data-var daily-volume uint u0)
(define-data-var last-reconciliation uint u0)

;; Payment transactions map
(define-map transactions
  { transaction-id: uint }
  {
    merchant: principal,
    customer: principal,
    amount: uint,
    currency: (string-ascii 10),
    payment-method: (string-ascii 50),
    status: uint,
    created-at: uint,
    processed-at: (optional uint),
    fraud-score: uint,
    gateway-fee: uint,
    reference-id: (string-ascii 100)
  }
)

;; Fraud detection map
(define-map fraud-checks
  { transaction-id: uint }
  {
    risk-level: uint,
    ip-reputation: uint,
    velocity-check: bool,
    amount-anomaly: bool,
    device-fingerprint: (string-ascii 100),
    blocked: bool,
    manual-review: bool
  }
)

;; Chargeback management map
(define-map chargebacks
  { chargeback-id: uint }
  {
    transaction-id: uint,
    reason-code: (string-ascii 20),
    amount: uint,
    initiated-at: uint,
    status: uint,
    evidence-submitted: bool,
    resolution-notes: (string-ascii 300),
    liability-shift: bool
  }
)

;; Merchant accounts map
(define-map merchant-accounts
  { merchant: principal }
  {
    account-status: uint,
    daily-limit: uint,
    monthly-volume: uint,
    transaction-count: uint,
    chargeback-ratio: uint,
    risk-rating: uint,
    last-settlement: uint
  }
)

;; Reconciliation records map
(define-map reconciliation-records
  { date: uint }
  {
    total-transactions: uint,
    total-volume: uint,
    total-fees: uint,
    successful-transactions: uint,
    failed-transactions: uint,
    refunded-amount: uint,
    chargeback-amount: uint
  }
)

;; Process payment transaction
(define-public (process-payment (customer principal) (amount uint) (currency (string-ascii 10)) (payment-method (string-ascii 50)) (reference-id (string-ascii 100)))
  (let
    (
      (transaction-id (+ (var-get transaction-counter) u1))
      (gateway-fee (/ (* amount u3) u100)) ;; 3% fee
      (merchant-account (default-to
        {
          account-status: u1,
          daily-limit: u1000000,
          monthly-volume: u0,
          transaction-count: u0,
          chargeback-ratio: u0,
          risk-rating: u1,
          last-settlement: u0
        }
        (map-get? merchant-accounts { merchant: tx-sender })
      ))
    )
    (asserts! (> amount u0) ERR-INVALID-AMOUNT)
    (asserts! (< amount (get daily-limit merchant-account)) ERR-INSUFFICIENT-FUNDS)
    (asserts! (> (len reference-id) u0) ERR-INVALID-STATUS)
    
    ;; Perform fraud check
    (let
      (
        (fraud-score (perform-fraud-check amount (get transaction-count merchant-account)))
      )
      (asserts! (< fraud-score u80) ERR-FRAUD-DETECTED)
      
      ;; Create transaction
      (map-set transactions
        { transaction-id: transaction-id }
        {
          merchant: tx-sender,
          customer: customer,
          amount: amount,
          currency: currency,
          payment-method: payment-method,
          status: STATUS-AUTHORIZED,
          created-at: stacks-block-height,
          processed-at: (some stacks-block-height),
          fraud-score: fraud-score,
          gateway-fee: gateway-fee,
          reference-id: reference-id
        }
      )
      
      ;; Record fraud check
      (map-set fraud-checks
        { transaction-id: transaction-id }
        {
          risk-level: (if (< fraud-score u30) RISK-LOW (if (< fraud-score u60) RISK-MEDIUM RISK-HIGH)),
          ip-reputation: u75,
          velocity-check: true,
          amount-anomaly: (> amount u50000),
          device-fingerprint: "web-browser-001",
          blocked: false,
          manual-review: (> fraud-score u70)
        }
      )
      
      ;; Update merchant account
      (map-set merchant-accounts
        { merchant: tx-sender }
        (merge merchant-account {
          transaction-count: (+ (get transaction-count merchant-account) u1),
          monthly-volume: (+ (get monthly-volume merchant-account) amount)
        })
      )
      
      ;; Update daily volume
      (var-set daily-volume (+ (var-get daily-volume) amount))
      (var-set transaction-counter transaction-id)
      
      (ok transaction-id)
    )
  )
)

;; Capture authorized payment
(define-public (capture-payment (transaction-id uint))
  (let
    (
      (transaction (unwrap! (map-get? transactions { transaction-id: transaction-id }) ERR-TRANSACTION-NOT-FOUND))
    )
    (asserts! (is-eq (get merchant transaction) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status transaction) STATUS-AUTHORIZED) ERR-INVALID-STATUS)
    
    (map-set transactions
      { transaction-id: transaction-id }
      (merge transaction {
        status: STATUS-CAPTURED,
        processed-at: (some stacks-block-height)
      })
    )
    
    (ok true)
  )
)

;; Refund transaction
(define-public (refund-payment (transaction-id uint) (refund-amount uint))
  (let
    (
      (transaction (unwrap! (map-get? transactions { transaction-id: transaction-id }) ERR-TRANSACTION-NOT-FOUND))
    )
    (asserts! (is-eq (get merchant transaction) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (or (is-eq (get status transaction) STATUS-CAPTURED) (is-eq (get status transaction) STATUS-SETTLED)) ERR-INVALID-STATUS)
    (asserts! (<= refund-amount (get amount transaction)) ERR-INVALID-AMOUNT)
    
    (map-set transactions
      { transaction-id: transaction-id }
      (merge transaction { status: STATUS-REFUNDED })
    )
    
    (ok true)
  )
)

;; File chargeback
(define-public (file-chargeback (transaction-id uint) (reason-code (string-ascii 20)) (chargeback-amount uint))
  (let
    (
      (chargeback-id (+ (var-get chargeback-counter) u1))
      (transaction (unwrap! (map-get? transactions { transaction-id: transaction-id }) ERR-TRANSACTION-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (<= chargeback-amount (get amount transaction)) ERR-INVALID-AMOUNT)
    
    (map-set chargebacks
      { chargeback-id: chargeback-id }
      {
        transaction-id: transaction-id,
        reason-code: reason-code,
        amount: chargeback-amount,
        initiated-at: stacks-block-height,
        status: CHARGEBACK-INITIATED,
        evidence-submitted: false,
        resolution-notes: "",
        liability-shift: false
      }
    )
    
    ;; Update transaction status
    (map-set transactions
      { transaction-id: transaction-id }
      (merge transaction { status: STATUS-DISPUTED })
    )
    
    (var-set chargeback-counter chargeback-id)
    (ok chargeback-id)
  )
)

;; Submit chargeback evidence
(define-public (submit-chargeback-evidence (chargeback-id uint) (evidence-notes (string-ascii 300)))
  (let
    (
      (chargeback (unwrap! (map-get? chargebacks { chargeback-id: chargeback-id }) ERR-TRANSACTION-NOT-FOUND))
      (transaction (unwrap! (map-get? transactions { transaction-id: (get transaction-id chargeback) }) ERR-TRANSACTION-NOT-FOUND))
    )
    (asserts! (is-eq (get merchant transaction) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status chargeback) CHARGEBACK-INITIATED) ERR-INVALID-STATUS)
    
    (map-set chargebacks
      { chargeback-id: chargeback-id }
      (merge chargeback {
        evidence-submitted: true,
        resolution-notes: evidence-notes,
        status: CHARGEBACK-UNDER-REVIEW
      })
    )
    
    (ok true)
  )
)

;; Perform daily reconciliation
(define-public (perform-reconciliation)
  (let
    (
      (today stacks-block-height)
      (current-volume (var-get daily-volume))
    )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (> (- today (var-get last-reconciliation)) u144) ERR-INVALID-STATUS) ;; Once per day
    
    (map-set reconciliation-records
      { date: today }
      {
        total-transactions: (var-get transaction-counter),
        total-volume: current-volume,
        total-fees: (/ (* current-volume u3) u100),
        successful-transactions: (var-get transaction-counter),
        failed-transactions: u0,
        refunded-amount: u0,
        chargeback-amount: u0
      }
    )
    
    (var-set last-reconciliation today)
    (var-set daily-volume u0)
    
    (ok true)
  )
)

;; Private function to perform fraud check
(define-private (perform-fraud-check (amount uint) (merchant-tx-count uint))
  (let
    (
      (amount-score (if (> amount u100000) u30 (if (> amount u10000) u20 u10)))
      (velocity-score (if (> merchant-tx-count u50) u15 u5))
      (base-score u15)
    )
    (+ base-score amount-score velocity-score)
  )
)

;; Get transaction details
(define-read-only (get-transaction (transaction-id uint))
  (map-get? transactions { transaction-id: transaction-id })
)

;; Get fraud check details
(define-read-only (get-fraud-check (transaction-id uint))
  (map-get? fraud-checks { transaction-id: transaction-id })
)

;; Get chargeback details
(define-read-only (get-chargeback (chargeback-id uint))
  (map-get? chargebacks { chargeback-id: chargeback-id })
)

;; Get merchant account
(define-read-only (get-merchant-account (merchant principal))
  (map-get? merchant-accounts { merchant: merchant })
)

;; Get reconciliation record
(define-read-only (get-reconciliation (date uint))
  (map-get? reconciliation-records { date: date })
)

;; Get transaction count
(define-read-only (get-transaction-count)
  (var-get transaction-counter)
)

;; Get chargeback count
(define-read-only (get-chargeback-count)
  (var-get chargeback-counter)
)

;; Get daily volume
(define-read-only (get-daily-volume)
  (var-get daily-volume)
)
