#!/usr/bin/env python3
"""
Independent Work No. 1 - Discretionary (DAC) information security policy model.
Astana IT University, Information Security Risk Management and Compliance.

Usage:
    python dac_model.py --variant 1          # users/objects taken from Appendix A
    python dac_model.py --users 5 --objects 5 [--seed 42]

Permission cell = 3-bit number:
    bit 2 (weight 4) = Read, bit 1 (weight 2) = Write, bit 0 (weight 1) = Delegate Rights
    0 = Full Denial ... 7 = Full Access
"""
import argparse
import random

READ, WRITE, DELEGATE = 4, 2, 1
FULL = READ | WRITE | DELEGATE
RIGHT_NAMES = {"read": READ, "write": WRITE, "delegate": DELEGATE,
               "delegate rights": DELEGATE}

# Appendix A: variant -> (subjects, objects)
VARIANTS = {
    1: (5, 5), 2: (4, 4), 3: (5, 4), 4: (6, 5), 5: (7, 6), 6: (8, 3),
    7: (9, 4), 8: (10, 4), 9: (3, 5), 10: (4, 6), 11: (5, 3), 12: (6, 4),
    13: (7, 4), 14: (8, 5), 15: (9, 6), 16: (10, 3), 17: (3, 4), 18: (4, 4),
    19: (5, 5), 20: (6, 6), 21: (7, 3), 22: (8, 4), 23: (9, 4), 24: (10, 5),
    25: (3, 6), 26: (4, 3), 27: (5, 4), 28: (6, 4), 29: (6, 5), 30: (8, 6),
}

USER_POOL = ["Admin", "Alua", "Anel", "Petrenko", "Ivanov", "Cybulenko",
             "Sidorov", "Nurlan", "Dias", "Madina"]


def bit_is_set(value, n):
    """n in {1,2,3}: Floor(value / 2^(n-1)) is odd -> bit n is 1 (as in the guidelines)."""
    return (value // 2 ** (n - 1)) % 2 == 1


def has_right(value, right):
    n = {DELEGATE: 1, WRITE: 2, READ: 3}[right]
    return bit_is_set(value, n)


def describe(value):
    if value == 0:
        return "Deny"
    if value == FULL:
        return "Full Access"
    parts = []
    if has_right(value, READ):
        parts.append("Read")
    if has_right(value, WRITE):
        parts.append("Write")
    if has_right(value, DELEGATE):
        parts.append("Delegate Rights")
    return ", ".join(parts)


def build_matrix(users, n_objects, rng):
    """Rows = subjects, columns = objects. First user is the administrator."""
    matrix = {}
    for i, u in enumerate(users):
        if i == 0:
            matrix[u] = [FULL] * n_objects
        else:
            matrix[u] = [rng.randint(0, 7) for _ in range(n_objects)]
    return matrix


def print_matrix(users, objects, matrix):
    w0 = max(len(u) for u in users + ["Subject / Object"]) + 2
    w = max(len(o) for o in objects) + 2
    cells = [[describe(matrix[u][j]) for j in range(len(objects))] for u in users]
    cw = max([w] + [len(c) + 2 for row in cells for c in row])
    print("Subject / Object".ljust(w0) + "".join(o.ljust(cw) for o in objects))
    print("-" * (w0 + cw * len(objects)))
    for u, row in zip(users, cells):
        print(u.ljust(w0) + "".join(c.ljust(cw) for c in row))
    print()
    print("Numeric (3-bit) form:")
    for u in users:
        print("  " + u.ljust(w0 - 2) + str(matrix[u]))
    print()


def ask_object(objects):
    raw = input(f"Which object is the operation performed on? (1-{len(objects)}) ").strip()
    if not raw.isdigit() or not (1 <= int(raw) <= len(objects)):
        print("Operation failed. No such object.")
        return None
    return int(raw) - 1


def session(user, users, objects, matrix):
    print(f"\nUser: {user}")
    print("Identification succeeded. Welcome to the system.")
    print("Your permissions:")
    for j, o in enumerate(objects):
        print(f"  {o}: {describe(matrix[user][j])}")
    while True:
        cmd = input("Awaiting your commands> ").strip().lower()
        if cmd in ("read", "write"):
            j = ask_object(objects)
            if j is None:
                continue
            need = READ if cmd == "read" else WRITE
            if has_right(matrix[user][j], need):
                print("Operation succeeded.")
            else:
                print("Operation denied. You do not have permission to perform this action.")
        elif cmd == "grant":
            raw = input(f"For which object is the right being granted? (1-{len(objects)}) ").strip()
            if not raw.isdigit() or not (1 <= int(raw) <= len(objects)):
                print("Operation failed. No such object.")
                continue
            j = int(raw) - 1
            right_name = input("Which right is being granted? (read / write / delegate) ").strip().lower()
            if right_name not in RIGHT_NAMES:
                print("Operation failed. Unknown right.")
                continue
            right = RIGHT_NAMES[right_name]
            target = input("To which user is the right being granted? ").strip()
            if target not in users:
                print("Operation failed. Unknown user.")
                continue
            # A subject may delegate only if it holds Delegate Rights on the object,
            # and only rights that it holds itself (administrator holds all).
            if not has_right(matrix[user][j], DELEGATE) or not has_right(matrix[user][j], right):
                print("Operation denied. You do not have permission to perform this action.")
                continue
            matrix[target][j] |= right
            print("Operation succeeded.")
        elif cmd == "matrix" and user == users[0]:  # administrator-only helper
            print_matrix(users, objects, matrix)
        elif cmd == "quit":
            print(f"Session for user {user} ended. Goodbye!\n")
            return
        else:
            print("Unknown command. Available: read, write, grant, quit")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", type=int, default=9)
    ap.add_argument("--users", type=int)
    ap.add_argument("--objects", type=int)
    ap.add_argument("--seed", type=int)
    a = ap.parse_args()
    n_users, n_obj = (a.users, a.objects) if a.users and a.objects else VARIANTS[a.variant]
    users = USER_POOL[:n_users]
    objects = [f"Object{i}" for i in range(1, n_obj + 1)]
    rng = random.Random(a.seed)
    matrix = build_matrix(users, n_obj, rng)

    print(f"DAC model: {n_users} subjects (first = administrator), {n_obj} objects\n")
    print_matrix(users, objects, matrix)

    while True:
        try:
            user = input("User: ").strip()
        except EOFError:
            break
        if user not in users:
            print("Identification failed. Unknown user.\n")
            continue
        session(user, users, objects, matrix)


if __name__ == "__main__":
    main()
