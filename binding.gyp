{
  "variables": {
    "gmssl_root%": "D:/GmSSL",
    "gmssl_build_dir%": "D:/GmSSL/build64-static"
  },
  "targets": [
    {
      "target_name": "gmssl_tls",
      "sources": [
        "native/addon.cc"
      ],
      "include_dirs": [
        "<(gmssl_root)/include"
      ],
      "defines": [
        "NAPI_VERSION=1",
        "ENABLE_SM4_ECB",
        "ENABLE_SM4_OFB",
        "ENABLE_SM4_CFB",
        "ENABLE_SM4_CCM",
        "ENABLE_SM4_XTS",
        "ENABLE_SM4_FF1",
        "ENABLE_SM9",
        "ENABLE_CMS",
        "ENABLE_SECP256R1",
        "ENABLE_SECP384R1",
        "ENABLE_LMS",
        "ENABLE_XMSS",
        "ENABLE_SPHINCS",
        "ENABLE_KYBER",
        "ENABLE_SHA1",
        "ENABLE_SHA2",
        "ENABLE_AES",
        "ENABLE_AES_CCM",
        "ENABLE_ZUC",
        "ENABLE_GHASH",
        "ENABLE_TLS",
        "ENABLE_QUIC",
        "ENABLE_SM4_CBC_MAC",
        "ENABLE_SKF",
        "ENABLE_SDF"
      ],
      "conditions": [
        [
          "OS=='win'",
          {
            "defines": [
              "WIN32",
              "_CRT_SECURE_NO_WARNINGS",
              "_WINSOCK_DEPRECATED_NO_WARNINGS"
            ],
            "libraries": [
              "<(gmssl_build_dir)/bin/Release/gmssl.lib",
              "Ws2_32.lib",
              "Advapi32.lib",
              "Shell32.lib",
              "User32.lib",
              "Gdi32.lib",
              "Winspool.lib",
              "Ole32.lib",
              "OleAut32.lib",
              "Uuid.lib",
              "Comdlg32.lib"
            ],
            "msvs_settings": {
              "VCCLCompilerTool": {
                "ExceptionHandling": 1,
                "RuntimeLibrary": 0,
                "AdditionalOptions": [
                  "/std:c++17",
                  "/utf-8"
                ]
              }
            }
          }
        ],
        [
          "OS=='linux'",
          {
            "libraries": [
              "<(gmssl_build_dir)/bin/libgmssl.a",
              "-ldl",
              "-lm",
              "-pthread"
            ],
            "ldflags": [
              "-static-libstdc++",
              "-static-libgcc"
            ],
            "cflags_cc": [
              "-std=c++17",
              "-fexceptions"
            ]
          }
        ],
        [
          "OS=='mac'",
          {
            "libraries": [
              "<(gmssl_build_dir)/bin/libgmssl.a",
              "-pthread",
              "-framework Security"
            ],
            "cflags_cc": [
              "-std=c++17",
              "-fexceptions"
            ],
            "xcode_settings": {
              "GCC_ENABLE_CPP_EXCEPTIONS": "YES"
            }
          }
        ]
      ]
    }
  ]
}
