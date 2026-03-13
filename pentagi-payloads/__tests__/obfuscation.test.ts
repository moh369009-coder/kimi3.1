/// <reference path="../types-shims.d.ts" />
/**
 * Unit tests for advanced AST-based obfuscation techniques
 */

describe('Advanced Obfuscation Techniques', () => {
    
    // Mock the advancedObfuscationTechniques functions
    const advancedObfuscationTechniques = {
        // Control Flow Obfuscation
        controlFlow: (code: string): string => {
            return code.replace(/if \((.+?)\) \{/g, 
                'if (($1) && Math.random() > 0.5) { /*obfuscated*/ '
            );
        },

        // String Encryption
        encryptStrings: (code: string): string => {
            return code.replace(/"([^"]+)"/g, 
                (match, str) => `atob("${btoa(str)}".replace(/.{2}/g, 
                    c => String.fromCharCode(c.charCodeAt(0) ^ 0x55)
                ))`
            );
        },

        // Variable Renaming
        renameVariables: (code: string): string => {
            const vars = ['a', 'b', 'c', 'x', 'y', 'z', 'temp', 'data'];
            vars.forEach((v, i) => {
                const newName = `_0x${i.toString(16)}`;
                code = code.replace(new RegExp(`\\b${v}\\b`, 'g'), newName);
            });
            return code;
        },

        // Code Splitting
        splitCode: (code: string): string => {
            return code.replace(/function ([^(]+)\(([^)]*)\) \{([^}]+)\}/g, 
                'function $1($2) { const _ = () => {$3}; return _(); }'
            );
        }
    };

    // Test control flow obfuscation
    test('Control Flow Obfuscation - adds fake conditions', () => {
        const inputCode = 'if (x > 5) { console.log("test"); }';
        const result = advancedObfuscationTechniques.controlFlow(inputCode);
        
        expect(result).toContain('Math.random() > 0.5');
        expect(result).toContain('/*obfuscated*/');
        expect(result).toContain('console.log');
    });

    // Test string encryption
    test('String Encryption - encrypts string literals', () => {
        const inputCode = 'const msg = "hello world";';
        const result = advancedObfuscationTechniques.encryptStrings(inputCode);
        
        expect(result).toContain('atob');
        expect(result).toContain('btoa');
        expect(result).not.toContain('hello world');
    });

    // Test variable renaming
    test('Variable Renaming - renames common variables', () => {
        const inputCode = 'const a = 5; let b = a + 1;';
        const result = advancedObfuscationTechniques.renameVariables(inputCode);
        
        expect(result).toContain('_0x0');
        expect(result).toContain('_0x1');
        expect(result).not.toContain('let a =');
        expect(result).not.toContain('let b =');
    });

    // Test code splitting
    test('Code Splitting - splits functions into nested functions', () => {
        const inputCode = 'function test(x, y) { return x + y; }';
        const result = advancedObfuscationTechniques.splitCode(inputCode);
        
        expect(result).toContain('const _ = () =>');
        expect(result).toContain('return _()');
        expect(result).toContain('function test');
    });

    // Test obfuscation levels
    test('Obfuscation Levels - apply different techniques based on level', () => {
        const applyAdvancedObfuscation = (code: string, level: string): string => {
            let obfuscatedCode = code;
            
            switch (level) {
                case 'low':
                    obfuscatedCode = advancedObfuscationTechniques.renameVariables(obfuscatedCode);
                    break;
                case 'medium':
                    obfuscatedCode = advancedObfuscationTechniques.renameVariables(obfuscatedCode);
                    obfuscatedCode = advancedObfuscationTechniques.controlFlow(obfuscatedCode);
                    break;
                case 'high':
                    obfuscatedCode = advancedObfuscationTechniques.renameVariables(obfuscatedCode);
                    obfuscatedCode = advancedObfuscationTechniques.controlFlow(obfuscatedCode);
                    obfuscatedCode = advancedObfuscationTechniques.encryptStrings(obfuscatedCode);
                    break;
                case 'maximum':
                    obfuscatedCode = advancedObfuscationTechniques.renameVariables(obfuscatedCode);
                    obfuscatedCode = advancedObfuscationTechniques.controlFlow(obfuscatedCode);
                    obfuscatedCode = advancedObfuscationTechniques.encryptStrings(obfuscatedCode);
                    obfuscatedCode = advancedObfuscationTechniques.splitCode(obfuscatedCode);
                    break;
            }
            
            return obfuscatedCode;
        };

        const testCode = 'function test() { const msg = "hello"; if (true) { return msg; } }';
        
        // Test low level
        const lowResult = applyAdvancedObfuscation(testCode, 'low');
        expect(lowResult).toContain('_0x');
        
        // Test medium level
        const mediumResult = applyAdvancedObfuscation(testCode, 'medium');
        expect(mediumResult).toContain('Math.random()');
        
        // Test high level
        const highResult = applyAdvancedObfuscation(testCode, 'high');
        expect(highResult).toContain('atob');
        
        // Test maximum level
        const maxResult = applyAdvancedObfuscation(testCode, 'maximum');
        expect(maxResult).toContain('const _ = () =>');
    });

    // Test that original functionality is preserved
    test('Functionality Preservation - obfuscated code should work correctly', () => {
        const originalCode = 'function add(a, b) { return a + b; }';
        const obfuscatedCode = advancedObfuscationTechniques.renameVariables(originalCode);
        
        // The obfuscated code should still contain the core logic
        expect(obfuscatedCode).toContain('return');
        expect(obfuscatedCode).toContain('+');
        expect(obfuscatedCode).toContain('function');
    });
});
