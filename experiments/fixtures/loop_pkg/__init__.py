"""Fixture: definiciones dentro de bucles y match (deben detectarse como condicionales)."""


def visible_top():
    return 1


for _i in range(3):
    def inside_for():
        return 2

    LOOP_CONST = 3

while False:
    def inside_while():
        return 4


match 1:
    case 1:
        def inside_match():
            return 5


class Box:
    for _j in range(2):
        def inside_class_for(self):
            return 6
