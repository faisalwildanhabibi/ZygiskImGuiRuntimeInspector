cmake_minimum_required(VERSION 3.22.1)
project(zygisk_tool LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)

FetchContent_Declare(
    imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG        v1.91.5
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(imgui)

FetchContent_Declare(
    shadowhook
    GIT_REPOSITORY https://github.com/bytedance/android-inline-hook.git
    GIT_TAG        v1.0.10
    GIT_SHALLOW    TRUE
)
FetchContent_GetProperties(shadowhook)
if(NOT shadowhook_POPULATED)
    FetchContent_Populate(shadowhook)
endif()

set(SH_CPP "${shadowhook_SOURCE_DIR}/shadowhook/src/main/cpp")
file(GLOB SHADOWHOOK_SRC
    "${SH_CPP}/*.c"
    "${SH_CPP}/arch/arm64/*.c"
    "${SH_CPP}/common/*.c"
    "${SH_CPP}/third_party/*/*.c"
)
add_library(shadowhook_static STATIC ${SHADOWHOOK_SRC})
target_compile_options(shadowhook_static PRIVATE -std=c17 -O2 -ffunction-sections -fdata-sections)
target_include_directories(shadowhook_static PUBLIC
    "${SH_CPP}"
    "${SH_CPP}/include"
    "${SH_CPP}/arch/arm64"
    "${SH_CPP}/common"
    "${SH_CPP}/third_party/xdl"
    "${SH_CPP}/third_party/bsd"
    "${SH_CPP}/third_party/lss"
)

set(IMGUI_SOURCES
    ${imgui_SOURCE_DIR}/imgui.cpp
    ${imgui_SOURCE_DIR}/imgui_draw.cpp
    ${imgui_SOURCE_DIR}/imgui_tables.cpp
    ${imgui_SOURCE_DIR}/imgui_widgets.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_android.cpp
)

add_library(zygisk_tool SHARED
    main.cpp
    stealth/stealth.cpp
    stealth/protection_detector.cpp
    hook/hook_manager.cpp
    il2cpp/il2cpp_api.cpp
    il2cpp/il2cpp_inspector.cpp
    ue4/ue4_inspector.cpp
    imgui_overlay/overlay.cpp
    imgui_overlay/menu_ui.cpp
    ${IMGUI_SOURCES}
)

target_include_directories(zygisk_tool PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/zygisk
    ${imgui_SOURCE_DIR}
    ${imgui_SOURCE_DIR}/backends
)

target_compile_definitions(zygisk_tool PRIVATE
    IMGUI_IMPL_OPENGL_ES3
)

target_link_libraries(zygisk_tool PRIVATE
    shadowhook_static
    EGL
    GLESv3
    android
    log
    dl
)

target_link_options(zygisk_tool PRIVATE
    -Wl,--gc-sections
    -Wl,--exclude-libs,ALL
)
