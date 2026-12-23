from contextlib import contextmanager
import pandas as pd
import numpy as np
import plotly.express as px

import streamlit as st
import sqlite3
import random
import string
import hashlib
import secrets
from pathlib import Path
from datetime import datetime

# ==========================================
# 1. CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SmartBank AI",
    page_icon="🏦",
    layout="wide"
)

DB_PATH = Path(__file__).parent / "bank.db"


# ==========================================
# 2. DATABASE CONNECTION
# ==========================================

@contextmanager
def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def initialize_database():
    with get_connection() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_no TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                age INTEGER NOT NULL,
                email TEXT NOT NULL,
                pin_salt TEXT NOT NULL,
                pin_hash TEXT NOT NULL,
                balance REAL DEFAULT 0,
                status TEXT DEFAULT 'Active',
                created_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_no TEXT NOT NULL,
                transaction_type TEXT NOT NULL,
                amount REAL NOT NULL,
                balance_after REAL NOT NULL,
                timestamp TEXT NOT NULL,
                FOREIGN KEY(account_no)
                REFERENCES accounts(account_no)
            )
        """)


initialize_database()


# ==========================================
# 3. PIN SECURITY
# ==========================================

def hash_pin(pin, salt=None):

    if salt is None:
        salt = secrets.token_hex(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode(),
        bytes.fromhex(salt),
        200000
    ).hex()

    return salt, hashed


def verify_pin(pin, salt, stored_hash):

    _, entered_hash = hash_pin(pin, salt)

    return secrets.compare_digest(
        entered_hash,
        stored_hash
    )


# ==========================================
# 4. ACCOUNT GENERATION
# ==========================================

def generate_account_number():

    while True:

        letters = random.choices(
            string.ascii_uppercase, k=3
        )

        numbers = random.choices(
            string.digits, k=3
        )

        special = random.choices("!@#$%", k=1)

        account = letters + numbers + special

        random.shuffle(account)

        account_no = "".join(account)

        with get_connection() as conn:
            exists = conn.execute(
                "SELECT id FROM accounts WHERE account_no=?",
                (account_no,)
            ).fetchone()

        if not exists:
            return account_no


# ==========================================
# 5. ACCOUNT FUNCTIONS
# ==========================================

def create_account(name, age, email, pin):

    salt, hashed_pin = hash_pin(pin)

    account_no = generate_account_number()

    try:

        with get_connection() as conn:

            conn.execute("""
                INSERT INTO accounts
                (account_no, name, age, email,
                 pin_salt, pin_hash, balance,
                 status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, 'Active', ?)
            """, (
                account_no,
                name,
                age,
                email,
                salt,
                hashed_pin,
                datetime.now().isoformat()
            ))

        return account_no

    except sqlite3.IntegrityError:
        return None


def authenticate(account_no, pin):

    with get_connection() as conn:

        account = conn.execute("""
            SELECT * FROM accounts
            WHERE account_no = ?
            AND status = 'Active'
        """, (account_no.strip().upper(),)).fetchone()

    if account and verify_pin(
        pin,
        account["pin_salt"],
        account["pin_hash"]
    ):
        return account

    return None


# ==========================================
# 6. TRANSACTION FUNCTIONS
# ==========================================

def record_transaction(conn, account_no, tx_type,
                       amount, balance):

    conn.execute("""
        INSERT INTO transactions
        (account_no, transaction_type,
         amount, balance_after, timestamp)
        VALUES (?, ?, ?, ?, ?)
    """, (
        account_no,
        tx_type,
        amount,
        balance,
        datetime.now().isoformat(timespec="seconds")
    ))


def deposit_money(account_no, amount):

    with get_connection() as conn:

        account = conn.execute("""
            SELECT balance FROM accounts
            WHERE account_no = ? AND status = 'Active'
        """, (account_no,)).fetchone()

        if not account:
            return False, "Account not found."

        new_balance = account["balance"] + amount

        conn.execute("""
            UPDATE accounts SET balance = ?
            WHERE account_no = ?
        """, (new_balance, account_no))

        record_transaction(
            conn, account_no, "Deposit",
            amount, new_balance
        )

    return True, "Money deposited successfully!"


def withdraw_money(account_no, amount):

    with get_connection() as conn:

        account = conn.execute("""
            SELECT balance FROM accounts
            WHERE account_no = ? AND status = 'Active'
        """, (account_no,)).fetchone()

        if not account:
            return False, "Account not found."

        if account["balance"] < amount:
            return False, "Insufficient balance."

        new_balance = account["balance"] - amount

        conn.execute("""
            UPDATE accounts SET balance = ?
            WHERE account_no = ?
        """, (new_balance, account_no))

        record_transaction(
            conn, account_no, "Withdrawal",
            amount, new_balance
        )

    return True, "Money withdrawn successfully!"


# ==========================================
# 7. UPDATE ACCOUNT
# ==========================================

def update_account(account_no, name, email, new_pin):

    with get_connection() as conn:

        if new_pin:

            salt, hashed = hash_pin(new_pin)

            conn.execute("""
                UPDATE accounts
                SET name=?, email=?,
                    pin_salt=?, pin_hash=?
                WHERE account_no=? AND status='Active'
            """, (name, email, salt, hashed, account_no))

        else:

            conn.execute("""
                UPDATE accounts
                SET name=?, email=?
                WHERE account_no=? AND status='Active'
            """, (name, email, account_no))


# ==========================================
# 8. ACCOUNT DETAILS
# ==========================================

def get_account(account_no):

    with get_connection() as conn:

        return conn.execute("""
            SELECT account_no, name, age,
                   email, balance, status, created_at
            FROM accounts
            WHERE account_no = ?
        """, (account_no,)).fetchone()


def get_transactions(account_no):

    with get_connection() as conn:

        return conn.execute("""
            SELECT transaction_type, amount,
                   balance_after, timestamp
            FROM transactions
            WHERE account_no = ?
            ORDER BY id DESC
        """, (account_no,)).fetchall()


# ==========================================
# 9. CLOSE ACCOUNT
# ==========================================

def close_account(account_no):

    with get_connection() as conn:

        account = conn.execute("""
            SELECT balance FROM accounts
            WHERE account_no = ? AND status='Active'
        """, (account_no,)).fetchone()

        if not account:
            return False, "Account not found."

        if account["balance"] != 0:
            return False, "Withdraw your remaining balance before closing."

        conn.execute("""
            UPDATE accounts
            SET status='Closed'
            WHERE account_no=?
        """, (account_no,))

    return True, "Account closed successfully."


# ==========================================
# 10. DASHBOARD
# ==========================================

st.title("🏦 SmartBank AI")
st.caption("Intelligent Banking & Financial Management System")

st.sidebar.title("🏦 SmartBank AI")

menu = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Create Account",
        "Deposit Money",
        "Withdraw Money",
        "Account Details",
        "Update Details",
        "Transaction History",
        "Close Account",
        "Financial Analytics"
    ]
)

st.sidebar.divider()
st.sidebar.caption("Version 1.0 | Python + SQLite + Streamlit")


# ==========================================
# 11. HOME DASHBOARD
# ==========================================

if menu == "Dashboard":

    st.header("Banking Dashboard")

    with get_connection() as conn:

        stats = conn.execute("""
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(balance), 0) AS balance
            FROM accounts
            WHERE status='Active'
        """).fetchone()

        tx_count = conn.execute("""
            SELECT COUNT(*) AS total
            FROM transactions
        """).fetchone()["total"]

    c1, c2, c3 = st.columns(3)

    c1.metric("Active Accounts", stats["total"])
    c2.metric("Total Bank Balance", f"₹{stats['balance']:,.2f}")
    c3.metric("Total Transactions", tx_count)

    st.divider()

    st.subheader("Welcome to SmartBank AI")

    st.write("""
    Manage your banking activities through a simple,
    interactive banking platform.

    **Available services:**

    - Create a new account.
    - Deposit and withdraw money.
    - View account information.
    - Update personal details.
    - Track transaction history.
    - Close your account.
    """)

    st.info(
        "Data Science, Machine Learning and GenAI "
        "modules will be integrated in future phases."
    )


# ==========================================
# 12. CREATE ACCOUNT
# ==========================================

elif menu == "Create Account":

    st.header("📝 Create New Account")

    with st.form("create_account"):

        name = st.text_input("Full Name")

        age = st.number_input(
            "Age", min_value=1,
            max_value=120, value=18
        )

        email = st.text_input("Email Address")

        pin = st.text_input(
            "Create 4-digit PIN",
            type="password",
            max_chars=4
        )

        confirm = st.text_input(
            "Confirm PIN",
            type="password",
            max_chars=4
        )

        submit = st.form_submit_button("Create Account")

        if submit:

            if not name.strip() or not email.strip():
                st.error("Please enter your name and email.")

            elif age < 18:
                st.error("Age must be 18 or above.")

            elif "@" not in email or "." not in email:
                st.error("Enter a valid email.")

            elif len(pin) != 4 or not pin.isdigit():
                st.error("PIN must contain exactly 4 digits.")

            elif pin != confirm:
                st.error("PINs do not match.")

            else:

                account_no = create_account(
                    name.strip(),
                    int(age),
                    email.strip(),
                    pin
                )

                if account_no:

                    st.success("Account created successfully!")

                    st.subheader("Your Account Information")

                    st.write("Name:", name)
                    st.write("Account Number:", account_no)
                    st.write("Opening Balance: ₹0")

                    st.warning(
                        "Save your account number safely. "
                        "Your PIN will not be displayed again."
                    )

                else:
                    st.error("Account creation failed. Try again.")


# ==========================================
# 13. DEPOSIT MONEY
# ==========================================

elif menu == "Deposit Money":

    st.header("💰 Deposit Money")

    with st.form("deposit_form"):

        acc = st.text_input("Account Number")

        pin = st.text_input("PIN", type="password")

        amount = st.number_input(
            "Deposit Amount (₹)",
            min_value=0.0,
            step=100.0
        )

        submit = st.form_submit_button("Deposit")

        if submit:

            account = authenticate(acc, pin)

            if not account:
                st.error("Invalid account number or PIN.")

            elif amount <= 0 or amount > 10000:
                st.error("Deposit must be between ₹1 and ₹10,000.")

            else:

                success, message = deposit_money(
                    account["account_no"], amount
                )

                if success:
                    st.success(message)

                    updated = get_account(account["account_no"])

                    st.metric(
                        "Available Balance",
                        f"₹{updated['balance']:,.2f}"
                    )
                else:
                    st.error(message)


# ==========================================
# 14. WITHDRAW MONEY
# ==========================================

elif menu == "Withdraw Money":

    st.header("💸 Withdraw Money")

    with st.form("withdraw_form"):

        acc = st.text_input("Account Number")

        pin = st.text_input("PIN", type="password")

        amount = st.number_input(
            "Withdrawal Amount (₹)",
            min_value=0.0,
            step=100.0
        )

        submit = st.form_submit_button("Withdraw")

        if submit:

            account = authenticate(acc, pin)

            if not account:
                st.error("Invalid account number or PIN.")

            elif amount <= 0:
                st.error("Enter a valid amount.")

            else:

                success, message = withdraw_money(
                    account["account_no"], amount
                )

                if success:
                    st.success(message)

                    updated = get_account(account["account_no"])

                    st.metric(
                        "Remaining Balance",
                        f"₹{updated['balance']:,.2f}"
                    )
                else:
                    st.error(message)


# ==========================================
# 15. ACCOUNT DETAILS
# ==========================================

elif menu == "Account Details":

    st.header("👤 Account Details")

    with st.form("details_form"):

        acc = st.text_input("Account Number")

        pin = st.text_input("PIN", type="password")

        submit = st.form_submit_button("View Account")

        if submit:

            account = authenticate(acc, pin)

            if not account:
                st.error("Invalid account number or PIN.")

            else:

                st.success("Account verified!")

                c1, c2 = st.columns(2)

                c1.metric("Account Holder", account["name"])
                c2.metric(
                    "Available Balance",
                    f"₹{account['balance']:,.2f}"
                )

                st.write("Account Number:", account["account_no"])
                st.write("Age:", account["age"])
                st.write("Email:", account["email"])
                st.write("Status:", account["status"])
                st.write("Created:", account["created_at"])


# ==========================================
# 16. UPDATE DETAILS
# ==========================================

elif menu == "Update Details":

    st.header("✏️ Update Account Details")

    with st.form("update_form"):

        acc = st.text_input("Account Number")

        pin = st.text_input("Current PIN", type="password")

        new_name = st.text_input("New Name")

        new_email = st.text_input("New Email")

        new_pin = st.text_input(
            "New PIN (optional)",
            type="password",
            max_chars=4
        )

        submit = st.form_submit_button("Update Details")

        if submit:

            account = authenticate(acc, pin)

            if not account:
                st.error("Invalid account number or PIN.")

            elif new_email and (
                "@" not in new_email or "." not in new_email
            ):
                st.error("Enter a valid email.")

            elif new_pin and (
                not new_pin.isdigit() or len(new_pin) != 4
            ):
                st.error("PIN must contain exactly 4 digits.")

            elif not new_name.strip() and not new_email.strip() and not new_pin:
                st.warning("Enter at least one detail to update.")

            else:

                update_account(
                    account["account_no"],
                    new_name.strip() or account["name"],
                    new_email.strip() or account["email"],
                    new_pin
                )

                st.success("Account updated successfully!")


# ==========================================
# 17. TRANSACTION HISTORY
# ==========================================

elif menu == "Transaction History":

    st.header("📊 Transaction History")

    with st.form("history_form"):

        acc = st.text_input("Account Number")

        pin = st.text_input("PIN", type="password")

        submit = st.form_submit_button("View Transactions")

        if submit:

            account = authenticate(acc, pin)

            if not account:
                st.error("Invalid account number or PIN.")

            else:

                transactions = get_transactions(
                    account["account_no"]
                )

                if transactions:

                    rows = [
                        {
                            "Type": t["transaction_type"],
                            "Amount": t["amount"],
                            "Balance After": t["balance_after"],
                            "Date": t["timestamp"]
                        }
                        for t in transactions
                    ]

                    st.dataframe(
                        rows,
                        use_container_width=True,
                        hide_index=True
                    )

                else:
                    st.info("No transactions found.")


# ==========================================
# 18. CLOSE ACCOUNT
# ==========================================

elif menu == "Close Account":

    st.header("🔒 Close Bank Account")

    with st.form("close_form"):

        acc = st.text_input("Account Number")

        pin = st.text_input("PIN", type="password")

        confirm = st.checkbox(
            "I confirm that I want to close this account."
        )

        submit = st.form_submit_button("Close Account")

        if submit:

            account = authenticate(acc, pin)

            if not account:
                st.error("Invalid account number or PIN.")

            elif not confirm:
                st.warning("Please confirm account closure.")

            else:

                success, message = close_account(
                    account["account_no"]
                )

                if success:
                    st.success(message)
                else:
                    st.error(message)


# ==========================================
# FINANCIAL ANALYTICS
# ==========================================

elif menu == "Financial Analytics":

    st.header("📊 Financial Analytics")

    with st.form("analytics_form"):

        acc = st.text_input("Account Number")

        pin = st.text_input("PIN", type="password")

        submit = st.form_submit_button("View Analytics")

    if submit:

        account = authenticate(acc, pin)

        # session lo unchutam, rerun ayina page poledu
        st.session_state["analytics_acc"] = (
            account["account_no"] if account else None
        )

        if not account:
            st.error("Invalid account number or PIN.")

    account_no = st.session_state.get("analytics_acc")

    if account_no:

        with get_connection() as conn:
            df = pd.read_sql_query(
                """
                SELECT transaction_type, amount,
                       balance_after, timestamp
                FROM transactions
                WHERE account_no = ?
                ORDER BY id
                """,
                conn,
                params=(account_no,)
            )

        if df.empty:
            st.info("No transactions found. Make a deposit first.")

        else:
            df["timestamp"] = pd.to_datetime(df["timestamp"])
            df["month"] = df["timestamp"].dt.strftime("%Y-%m")

            totals = df.groupby("transaction_type")["amount"].sum()
            deposits = totals.get("Deposit", 0)
            withdrawals = totals.get("Withdrawal", 0)

            st.caption(f"Account: {account_no}")

            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Total Deposits", f"₹{deposits:,.2f}")
            c2.metric("Total Withdrawals", f"₹{withdrawals:,.2f}")
            c3.metric("Current Balance", f"₹{df['balance_after'].iloc[-1]:,.2f}")
            c4.metric("Transactions", len(df))

            st.subheader("Balance Trend")
            st.plotly_chart(
                px.line(df, x="timestamp", y="balance_after", markers=True)
            )

            st.subheader("Monthly Cash Flow")
            monthly = df.groupby(
                ["month", "transaction_type"], as_index=False
            )["amount"].sum()
            fig = px.bar(
                monthly, x="month", y="amount",
                color="transaction_type", barmode="group"
            )
            fig.update_xaxes(type="category")
            st.plotly_chart(fig)

            st.subheader("Statistics")
            st.dataframe(
                df.groupby("transaction_type")["amount"].describe().round(2)
            )

            # IQR method: asaadharanamga pedda transactions
            st.subheader("Unusual Transactions")
            grouped = df.groupby("transaction_type")["amount"]
            q1 = grouped.transform("quantile", 0.25)
            q3 = grouped.transform("quantile", 0.75)
            unusual = df[df["amount"] > q3 + 1.5 * (q3 - q1)]

            if unusual.empty:
                st.success("No unusual transactions found.")
            else:
                st.dataframe(unusual.drop(columns="month"), hide_index=True)

            st.download_button(
                "Download CSV",
                df.drop(columns="month").to_csv(index=False),
                "my_transactions.csv",
                "text/csv"
            )


# ==========================================
# 19. FOOTER
# ==========================================

st.divider()

st.caption(
    "SmartBank AI | Educational Banking Prototype | Version 1.0"
)