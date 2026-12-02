// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import "database/sql"

// Handle returns the database the store runs on and whether it is Postgres, so
// a sibling store that must share its transactions' database (the code scan
// store, W42-12) opens on the same handle instead of a second pool.
func (s *Store) Handle() (db *sql.DB, postgres bool) { return s.db, s.postgres }
