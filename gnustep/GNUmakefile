# Inspectan.app — GNUstep / NeXTSPACE front end.
#   . /Developer/Makefiles/GNUstep.sh   (NeXTSPACE)   or   . /usr/share/GNUstep/Makefiles/GNUstep.sh
#   make && make install GNUSTEP_INSTALLATION_DOMAIN=LOCAL
include $(GNUSTEP_MAKEFILES)/common.make

APP_NAME = Inspectan
Inspectan_OBJC_FILES = main.m Service.m Controller.m
Inspectan_RESOURCE_FILES = Inspectan.png
Inspectan_MAIN_MODEL_FILE =
Inspectan_APPLICATION_ICON = Inspectan.png
ADDITIONAL_OBJCFLAGS += -fobjc-arc -Wall -Wno-unused-parameter

include $(GNUSTEP_MAKEFILES)/application.make
