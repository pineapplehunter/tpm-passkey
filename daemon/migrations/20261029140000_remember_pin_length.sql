-- Historical verifiers do not reveal the PIN length. Keep their authenticated state intact.
ALTER TABLE client_pin_state ADD COLUMN pin_code_point_length INTEGER
    CHECK (pin_code_point_length BETWEEN 4 AND 63);
