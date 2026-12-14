# dac-access-control-lab

Independent Work No. 1: implementation of a discretionary access control (DAC)
information security policy model. Astana IT University, course
"Information Security Risk Management and Compliance". Variant 9
(3 subjects, 5 objects).

## Run

python dac_model.py --seed 5

Users: Admin (administrator), Alua, Anel.
Commands: read, write, grant, quit (Admin also: matrix).

## Permission encoding (3 bits)

4 = Read, 2 = Write, 1 = Delegate Rights; 0 = Deny, 7 = Full Access.
