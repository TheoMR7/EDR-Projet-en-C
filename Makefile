CC = gcc
CFLAGS = -Wall -Wextra -Werror -O2 -I./include
LDFLAGS = -ldl -lSDL2 -lSDL2_gfx -lm

SRCS = $(wildcard src/*.c)
HEADERS = $(wildcard include/*.h)
OBJS = $(patsubst src/%.c,obj/%.o,$(SRCS))

# Cibles principales : l'executable EDR et le plugin dynamique
PLUGIN_DIR = extensions
PLUGIN_SO = $(PLUGIN_DIR)/rules_dot10.so

all: esgi_edr $(PLUGIN_SO)

esgi_edr: $(OBJS)
	$(CC) $(OBJS) -o $@ $(LDFLAGS)

obj/%.o: src/%.c $(HEADERS)
	@mkdir -p obj
	$(CC) $(CFLAGS) -c $< -o $@

# Compilation du plugin dynamique (.so) avec -fPIC et -shared
$(PLUGIN_SO): plugins/rules_dot10.c $(HEADERS)
	@mkdir -p $(PLUGIN_DIR)
	$(CC) $(CFLAGS) -fPIC -shared $< -o $@

# Petit programme de demonstration du module d'alertes
obj/test_alert: tests/test_alert.c obj/alert.o obj/state_table.o $(HEADERS)
	$(CC) $(CFLAGS) tests/test_alert.c obj/alert.o obj/state_table.o -o $@ $(LDFLAGS)

test: all obj/test_alert
	./obj/test_alert

clean:
	rm -rf obj $(PLUGIN_DIR)

fclean: clean
	rm -f esgi_edr

re:
	$(MAKE) fclean
	$(MAKE) all

.PHONY: all test clean fclean re