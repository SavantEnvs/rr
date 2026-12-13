/* Fixture for mayhem/test.sh: a tiny program with a build-id and DWARF. */
#include <stdio.h>
#include "hello_util.h"

int main(int argc, char** argv) {
  (void)argv;
  printf("%d\n", hello_add(argc, 41));
  return 0;
}
