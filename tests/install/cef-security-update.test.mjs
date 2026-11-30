// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { planCefPinUpdate } from '../../scripts/cef-security-update.mjs';
import { pin } from '../../scripts/cef-candidate-sbom.mjs';

const base = {
    "cef": "158.0.6+g23f1736",
    "chromium": "158.0.8127.89",
    "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
};
const cases = [
    [
        {
            "cef": "158.0.6+g23f1736",
            "chromium": "158.0.8127.89",
            "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        },
        "UNCHANGED",
        "EXACT_PIN"
    ],
    [
        {
            "cef": "158.0.6+g23f1736",
            "chromium": "158.0.8127.89",
            "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "REFUSE",
        "SAME_ARCHIVE_DIFFERENT_DIGEST"
    ],
    [
        {
            "cef": "158.0.7+g1234567",
            "chromium": "158.0.8127.90",
            "archive": "cef_binary_158.0.7+g1234567+chromium-158.0.8127.90_windows64_minimal.tar.bz2",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        },
        "REFUSE",
        "DISTINCT_ARCHIVE_SAME_DIGEST"
    ],
    [
        {
            "cef": "158.0.5+g1234567",
            "chromium": "158.0.8127.90",
            "archive": "cef_binary_158.0.5+g1234567+chromium-158.0.8127.90_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "REFUSE",
        "VERSION_DOWNGRADE"
    ],
    [
        {
            "cef": "158.0.7+g1234567",
            "chromium": "158.0.8127.88",
            "archive": "cef_binary_158.0.7+g1234567+chromium-158.0.8127.88_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "REFUSE",
        "VERSION_DOWNGRADE"
    ],
    [
        {
            "cef": "157.0.9+g1234567",
            "chromium": "157.0.9000.1",
            "archive": "cef_binary_157.0.9+g1234567+chromium-157.0.9000.1_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "REFUSE",
        "VERSION_DOWNGRADE"
    ],
    [
        {
            "cef": "158.0.6+g1234567",
            "chromium": "158.0.8127.89",
            "archive": "cef_binary_158.0.6+g1234567+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "HOLD",
        "UNORDERED_CEF_REVISION"
    ],
    [
        {
            "cef": "158.0.6+g1234567",
            "chromium": "158.0.8127.90",
            "archive": "cef_binary_158.0.6+g1234567+chromium-158.0.8127.90_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "HOLD",
        "UNORDERED_CEF_REVISION"
    ],
    [
        {
            "cef": "158.0.6+g23f1736",
            "chromium": "158.0.8127.90",
            "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.90_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "REVIEW_REQUIRED",
        "FORWARD_VERSION"
    ],
    [
        {
            "cef": "158.0.10+g1234567",
            "chromium": "158.0.8127.100",
            "archive": "cef_binary_158.0.10+g1234567+chromium-158.0.8127.100_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "REVIEW_REQUIRED",
        "FORWARD_VERSION"
    ],
    [
        {
            "cef": "159.0.0+g1234567",
            "chromium": "159.0.1.1",
            "archive": "cef_binary_159.0.0+g1234567+chromium-159.0.1.1_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "REVIEW_REQUIRED",
        "FORWARD_VERSION"
    ],
    [
        {
            "cef": "158.0.7+g1234567",
            "chromium": "158.0.8127.89",
            "archive": "cef_binary_158.0.7+g1234567+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "REVIEW_REQUIRED",
        "FORWARD_VERSION"
    ]
];
const invalid = [
    null,
    {
        "cef": "158.0.6+g23f1736",
        "chromium": "158.0.8127.89",
        "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
        "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
    },
    {
        "cef": "158.0.6+g23f1736",
        "chromium": "158.0.8127.89",
        "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
        "sha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    },
    {
        "cef": "158.0.6+g23f1736",
        "chromium": "158.0.8127.89",
        "archive": "../cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    {
        "cef": "158.00.6+g23f1736",
        "chromium": "158.0.8127.89",
        "archive": "cef_binary_158.00.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
        "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    },
    {
        "cef": "158.0.6+g23f1736",
        "chromium": "159.0.8127.89",
        "archive": "cef_binary_158.0.6+g23f1736+chromium-159.0.8127.89_windows64_minimal.tar.bz2",
        "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    },
    {
        "cef": "158.0.6+g23f1736",
        "chromium": "158.0.8127",
        "archive": "cef_binary_158.0.6+g23f1736+chromium-158.0.8127_windows64_minimal.tar.bz2",
        "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    },
    {
        "cef": "158.0.6+gXYZ",
        "chromium": "158.0.8127.89",
        "archive": "cef_binary_158.0.6+gXYZ+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
        "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    },
    {
        "cef": "0.0.0+g23f1736",
        "chromium": "0.0.0.0",
        "archive": "cef_binary_0.0.0+g23f1736+chromium-0.0.0.0_windows64_minimal.tar.bz2",
        "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    },
    {
        "cef": "158.0.9999999999+g23f1736",
        "chromium": "158.0.8127.89",
        "archive": "cef_binary_158.0.9999999999+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2",
        "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }
];
for (const [index,[candidate,decision,reason]] of cases.entries()) test('CEF pin decision ' + index, () => {
    const result = planCefPinUpdate(base,candidate);
    assert.equal(result.decision,decision);
    assert.equal(result.reason,reason);
    for (const flag of ['installable','startupEnabled','releaseApproved','automaticUpdate']) assert.equal(result[flag],false);
    assert.equal(result.advisoryReview,'NOT RUN');
    assert.equal(result.signatureReview,'NOT RUN');
});
for (const [index,candidate] of invalid.entries()) test('reject malformed CEF pin ' + index, () => {
    assert.throws(() => planCefPinUpdate(base,candidate));
    assert.throws(() => planCefPinUpdate(candidate,base));
});
test('current build pin is valid but never authorizes activation', () => {
    const result = planCefPinUpdate(pin,pin);
    assert.equal(result.decision,'UNCHANGED');
    assert.equal(result.startupEnabled,false);
    assert.equal(result.releaseApproved,false);
});
